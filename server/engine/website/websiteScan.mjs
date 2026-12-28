import dns from 'node:dns/promises';
import { normaliseTarget, resolveAndValidate, safeRequest, SafetyError } from './safety.mjs';
import { analyseHeaders, parseSetCookies, fingerprintTechnologies, evaluateSpf, evaluateDmarc, evaluateDkim, computeWebsiteScore } from './websiteChecks.mjs';
import { matchVulnerabilities, WEBSITE_VULN_SNAPSHOT_META, queryOsv, osvMatchesToFindings } from './vulnIntel.mjs';

export const WEBSITE_CHECK_DEFS = [
  { id: 'target-validation', label: 'Target validation & DNS safety', coverage: true },
  { id: 'dns-email', label: 'DNS & email security', coverage: true },
  { id: 'https-tls', label: 'HTTPS, TLS & certificate', coverage: true },
  { id: 'http-headers', label: 'HTTP security headers', coverage: true },
  { id: 'cookies', label: 'Cookie security attributes', coverage: true },
  { id: 'public-exposure', label: 'Public exposure checks', coverage: true },
  { id: 'fingerprinting', label: 'Technology fingerprinting', coverage: true },
  { id: 'vulnerability-intel', label: 'Known vulnerability intelligence', coverage: true },
  { id: 'scoring', label: 'Transparent security scoring', coverage: false },
];

export const WEBSITE_LIMITATIONS = [
  'Limited external, unauthenticated black-box assessment: authenticated areas, business logic, post-load client behaviour and actual exploitability were not tested.',
  'DNS checks use the server resolver for SPF/DMARC/DKIM TXT records; DKIM is only checked at common selectors. DNSSEC uses a public DNS-over-HTTPS probe (Cloudflare) and may be unavailable or differ from other resolvers.',
  'Headers, cookies and redirects reflect the responses fetched during this assessment. JavaScript-set cookies or other paths are not visible; banners can be misconfigured or spoofed.',
  'Technology versions come only from public banners, asset names, meta tags and comments. Vulnerability matches are POTENTIAL version-based leads, never confirmation of exploitability.',
  'Public exposure probes use fixed paths. Sensitive-file probes use HEAD only and never download file bodies; a missing finding does not prove absence.',
  'TLS data comes from the Node.js handshake. Node enforces a modern minimum protocol by default, so legacy protocol support may not be observable. HSTS is evaluated from the response header only.',
  'The security score is a transparent indicator based only on checks that ran; its maximum is 95. It is not proof that a website is secure.',
];

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'informational'];
const VERIFICATION_ORDER = ['CONFIRMED', 'POTENTIAL', 'INFORMATIONAL', 'NOT VERIFIED', 'NOT TESTED'];
const HTTP_REF = ['https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html', 'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html'];

export function nowIso() {
  return new Date().toISOString();
}

export function slug(text) {
  return String(text || 'finding')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
}

export function hostForUrl(hostname) {
  return String(hostname).includes(':') ? `[${hostname}]` : hostname;
}

export function originForTarget(target) {
  return `${target.scheme}//${target.url?.host || hostForUrl(target.hostname) + (target.explicitPort ? `:${target.port}` : '')}`;
}

export function originFromFinal(finalTarget) {
  return `${finalTarget.scheme}//${finalTarget.url.host}`;
}

export function createFindingFactory() {
  const counts = new Map();
  return function makeFinding(input) {
    const endpoint = input.endpoint || '/';
    const endpointSlug = slug(endpoint) || 'root';
    const baseId = `${input.ruleId}:${endpointSlug}${input.dedupeKey ? `:${slug(input.dedupeKey)}` : ''}`;
    const used = (counts.get(baseId) || 0) + 1;
    counts.set(baseId, used);
    return {
      id: used === 1 ? baseId : `${baseId}#${used}`,
      ruleId: input.ruleId,
      checkId: input.checkId,
      title: input.title,
      category: input.category,
      severity: input.severity || 'low',
      verification: input.verification || 'INFORMATIONAL',
      confidence: Math.max(0, Math.min(1, input.confidence === undefined ? 0.8 : Number(input.confidence))),
      cwe: input.cwe || null,
      cve: input.cve || null,
      cvss: input.cvss || null,
      endpoint,
      evidenceSummary: String(input.evidenceSummary || ''),
      evidenceRecords: (Array.isArray(input.evidenceRecords) ? input.evidenceRecords : []).map((r) => ({
        type: r.type || 'observation',
        source: r.source || 'NEXA Website Security Lab',
        detail: r.detail ?? r.value ?? '',
        url: r.url || undefined,
      })),
      explanation: input.explanation || '',
      impact: input.impact || '',
      remediation: input.remediation || '',
      references: (input.references || []).filter(Boolean).slice(0, 5),
      intelligenceSource: input.intelligenceSource || undefined,
    };
  };
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const s = SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity);
    if (s !== 0) return s;
    const v = VERIFICATION_ORDER.indexOf(a.verification) - VERIFICATION_ORDER.indexOf(b.verification);
    if (v !== 0) return v;
    return a.id.localeCompare(b.id);
  });
}

export function computeCoverage(checks) {
  const covered = checks.filter((c) => WEBSITE_CHECK_DEFS.find((d) => d.id === c.id)?.coverage);
  const completed = covered.filter((c) => c.status === 'completed').length;
  const notTested = covered.filter((c) => c.status === 'not-tested').length;
  return {
    planned: covered.length,
    completed,
    notTested,
    percent: covered.length ? Math.round((completed / covered.length) * 100) : 0,
    checks: covered.map((c) => ({ id: c.id, label: c.label, status: c.status, detail: c.detail })),
    note: 'Coverage = completed top-level checks ÷ implemented checks. Not-tested checks (for example DNS email policy on a laboratory IP host) reduce coverage. Coverage is not a measure of site quality.',
  };
}

export function extractScriptSrcs(html) {
  const out = [];
  const re = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi;
  let m;
  while ((m = re.exec(String(html || '').slice(0, 600_000))) && out.length < 12) out.push(m[1]);
  return out;
}

export function extractHtmlComments(html) {
  const out = [];
  const re = /<!--([\s\S]*?)-->/g;
  let m;
  while ((m = re.exec(String(html || '').slice(0, 600_000))) && out.length < 20) {
    const text = m[1].replace(/\s+/g, ' ').trim();
    if (text && text.length <= 300) out.push(text);
  }
  return out;
}

export function titleFromHtml(html) {
  const m = String(html || '').slice(0, 200_000).match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  return m ? m[1].replace(/\s+/g, ' ').trim().slice(0, 160) : null;
}


// ---------------------------------------------------------------------------
// DNS helpers & evaluation
// ---------------------------------------------------------------------------
function withTimeout(promise, ms, label) {
  let timer;
  return Promise.race([
    promise.finally(() => clearTimeout(timer)),
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(Object.assign(new Error(`${label} timed out after ${ms} ms`), { code: 'DNS_TIMEOUT' })), ms);
    }),
  ]);
}

function flattenTxt(res) {
  if (res === undefined || res === null) return [];
  if (typeof res === 'string') return [res];
  if (!Array.isArray(res)) return [String(res)];
  return res.map((entry) => (Array.isArray(entry) ? entry.join('') : String(entry ?? ''))).filter((s) => s.length > 0);
}

function isHardDnsError(err) {
  const code = String(err?.code || '').toUpperCase();
  return !['ENOTFOUND', 'ENODATA', 'NXDOMAIN', 'NOTFOUND', 'REFUSED'].includes(code);
}

async function dohTxtLookup(name, fetchImpl, timeoutMs = 4000) {
  if (typeof fetchImpl !== 'function') return { ok: false, error: 'fetch-unavailable' };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`;
    const res = await fetchImpl(url, { headers: { accept: 'application/dns-json' }, signal: controller.signal });
    if (!res.ok) return { ok: false, error: `DoH HTTP ${res.status}` };
    const data = await res.json();
    const status = data?.Status;
    if (status === 3) return { ok: true, records: [] };
    if (status !== 0) return { ok: false, error: `DoH status ${status}` };
    const answers = Array.isArray(data?.Answer) ? data.Answer : [];
    const records = answers
      .filter((a) => a && a.type === 16 && typeof a.data === 'string')
      .map((a) =>
        a.data
          .trim()
          .replace(/^"|"$/g, '')
          .split(/"\s+"/)
          .join('')
          .replace(/\\"/g, '"'),
      )
      .filter(Boolean);
    return { ok: true, records };
  } catch (err) {
    return { ok: false, error: err?.name === 'AbortError' ? 'DoH timeout' : 'DoH request failed' };
  } finally {
    clearTimeout(timer);
  }
}

export async function queryTxt(resolver, name, timeoutMs = 3500, fetchImpl = null) {
  let resolverError = null;
  let resolverRecords = null;
  if (resolver && typeof resolver.resolveTxt === 'function') {
    try {
      const res = await withTimeout(resolver.resolveTxt(name), timeoutMs, `DNS TXT lookup for ${name}`);
      resolverRecords = flattenTxt(res);
    } catch (err) {
      resolverError = err;
    }
  } else {
    resolverError = Object.assign(new Error('resolver-unavailable'), { code: 'resolver-unavailable' });
  }
  if (resolverRecords && resolverRecords.length > 0) return { records: resolverRecords, error: null, hard: false, source: 'system-resolver' };
  if (resolverRecords && resolverRecords.length === 0) return { records: [], error: null, hard: false, source: 'system-resolver' };

  // System resolver failed (for example ECONNREFUSED/ENODATA). Confirm via Cloudflare DoH TXT when available.
  const doh = await dohTxtLookup(name, fetchImpl);
  if (doh.ok) return { records: doh.records, error: null, hard: false, source: 'cloudflare-doh' };
  const code = resolverError?.code || resolverError?.message || 'DNS error';
  return { records: [], error: code, hard: isHardDnsError(resolverError || new Error(code)), source: null, dohError: doh.error };
}

export async function dnssecProbe(domain, fetchImpl) {
  if (typeof fetchImpl !== 'function') return { status: 'unverified', detail: 'DoH client unavailable.' };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4000);
  try {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=DS`;
    const res = await fetchImpl(url, { headers: { accept: 'application/dns-json' }, signal: controller.signal });
    if (!res.ok) return { status: 'unverified', detail: `DoH probe returned HTTP ${res.status}.` };
    const data = await res.json();
    const answers = Array.isArray(data?.Answer) ? data.Answer : [];
    const ds = answers.filter((a) => a && a.type === 43);
    if (ds.length > 0) return { status: 'signed', detail: `DS record(s) observed via Cloudflare DoH (${ds.length}); full chain validation was not performed.` };
    if (data?.Status === 3) return { status: 'not-indicated', detail: 'Cloudflare DoH returned NXDOMAIN when querying DS records.' };
    if (data?.Status === 0) return { status: 'not-indicated', detail: 'Cloudflare DoH returned no DS record for the domain.' };
    return { status: 'unverified', detail: `DoH returned DNS status ${data?.Status ?? 'unknown'}; DNSSEC could not be determined.` };
  } catch (err) {
    return { status: 'unverified', detail: err?.name === 'AbortError' ? 'DoH probe timed out.' : 'DoH probe failed (provider/network unavailable).' };
  } finally {
    clearTimeout(timer);
  }
}

export async function evaluateDns({ domain, resolver, fetchImpl, addFinding, ensureActive }) {
  const spfTxt = await queryTxt(resolver, domain, 3500, fetchImpl);
  const dmarcTxt = await queryTxt(resolver, `_dmarc.${domain}`, 3500, fetchImpl);
  const selectors = ['default', 'google', 'selector1', 'selector2', 'k1', 'mail'];
  const dkimQueries = await Promise.all(selectors.map((sel) => queryTxt(resolver, `${sel}._domainkey.${domain}`, 3500, fetchImpl)));
  const txtSources = [...new Set([spfTxt.source, dmarcTxt.source, ...dkimQueries.map((q) => q.source)].filter(Boolean))];
  const dkimFound = dkimQueries.map((q, i) => ({ selector: selectors[i], ...evaluateDkim(q.records) })).find((d) => d.found) || null;
  const dnssec = await dnssecProbe(domain, fetchImpl);
  ensureActive();
  const spf = evaluateSpf(spfTxt.records);
  const dmarc = evaluateDmarc(dmarcTxt.records);
  const systemicFailure = spfTxt.hard && dmarcTxt.hard;
  const dns = { applicable: true, domain, spf, dmarc, dkim: { found: Boolean(dkimFound), selector: dkimFound?.selector || null, record: dkimFound?.record || null, selectorsTried: selectors }, dnssec, records: { txtCount: spfTxt.records.length, dmarcTxtCount: dmarcTxt.records.length, txtSources } };
  if (systemicFailure) return { dns, status: 'not-tested', detail: `DNS TXT queries could not be completed (${spfTxt.error || dmarcTxt.error}). No DNS conclusions were drawn.`, systemicFailure: true };

  if (spf.status === 'missing') {
    addFinding({
      ruleId: 'WEB-DNS-SPF-MISSING', checkId: 'dns-email', title: 'SPF record not found for the domain', category: 'DNS & Email Security', severity: 'medium', verification: 'CONFIRMED', confidence: 0.86, cwe: 'CWE-290', endpoint: `TXT ${domain}`,
      evidenceSummary: `No TXT record beginning "v=spf1" was returned for ${domain}. Record absence was observed directly from the resolver response.`,
      evidenceRecords: [{ type: 'dns-txt', source: `TXT ${domain}`, detail: spfTxt.records.length ? `${spfTxt.records.length} TXT record(s); none begin with v=spf1.` : 'No TXT records returned.' }],
      explanation: 'Without an SPF policy, receiving mail servers have no published list of hosts authorised to send mail for this domain, making sender spoofing easier.',
      impact: 'Attackers may send email appearing to originate from this domain; DMARC alignment and spoofing protections are weaker.',
      remediation: 'Publish an SPF TXT record listing only authorised senders and ending in "-all" (or "~all" during rollout), staying within the 10-lookup limit.',
      references: ['https://www.rfc-editor.org/rfc/rfc7208', 'https://cwe.mitre.org/data/definitions/290.html'],
    });
  } else if (['permissive', 'neutral', 'no-all'].includes(spf.status)) {
    const isPerm = spf.status === 'permissive';
    const isNeutral = spf.status === 'neutral';
    addFinding({
      ruleId: isPerm ? 'WEB-DNS-SPF-PERMISSIVE' : isNeutral ? 'WEB-DNS-SPF-NEUTRAL' : 'WEB-DNS-SPF-NO-ALL',
      checkId: 'dns-email',
      title: isPerm ? 'SPF policy authorises all senders (+all)' : isNeutral ? 'SPF policy uses a neutral qualifier (?all)' : 'SPF record has no explicit "all" mechanism',
      category: 'DNS & Email Security', severity: isPerm ? 'high' : isNeutral ? 'low' : 'medium', verification: isPerm || isNeutral ? 'CONFIRMED' : 'POTENTIAL', confidence: isPerm ? 0.92 : isNeutral ? 0.86 : 0.72, cwe: 'CWE-290', endpoint: `TXT ${domain}`,
      evidenceSummary: `SPF record observed: ${spf.record}`,
      evidenceRecords: [{ type: 'dns-txt', source: `TXT ${domain}`, detail: spf.record }],
      explanation: isPerm
        ? 'The SPF record ends in "+all" (or bare "all", which defaults to "+all"), authorising every host to send mail for this domain and making SPF ineffective against spoofing.'
        : isNeutral
          ? 'The SPF policy ends in "?all", explicitly making no assertion about unauthorised senders. Receivers are unlikely to penalise spoofed mail.'
          : 'The SPF record does not end with an explicit "all" mechanism. RFC 7208 expects a terminating mechanism so receivers have a clear default for unauthorised senders.',
      impact: 'Spoofed email is more likely to be accepted or only weakly scored.',
      remediation: isPerm ? 'Replace "+all" with "-all" (recommended) or "~all" after listing only legitimate senders.' : 'Add a terminating "-all" mechanism (or "~all" during rollout) and validate legitimate mail flows.',
      references: ['https://www.rfc-editor.org/rfc/rfc7208'],
    });
  }
  if (spf.lookupCount > 10) {
    addFinding({
      ruleId: 'WEB-DNS-SPF-LOOKUPS', checkId: 'dns-email', title: 'SPF record exceeds the 10 DNS lookup mechanism limit', category: 'DNS & Email Security', severity: 'low', verification: 'POTENTIAL', confidence: 0.72, cwe: 'CWE-290', endpoint: `TXT ${domain}`,
      evidenceSummary: `${spf.lookupCount} lookup-producing terms (include/a/mx/ptr/exists/redirect) observed in the SPF record.`,
      evidenceRecords: [{ type: 'dns-txt', source: `TXT ${domain}`, detail: spf.record }],
      explanation: 'SPF allows at most 10 DNS lookup mechanisms. Exceeding the limit can produce a permerror and make SPF unreliable.',
      impact: 'SPF evaluation may fail for legitimate mail and weaken spoofing protection.',
      remediation: 'Consolidate include mechanisms and remove unused senders so the record stays within 10 lookups.',
      references: ['https://www.rfc-editor.org/rfc/rfc7208'],
    });
  }
  if (dmarc.status === 'missing') {
    addFinding({
      ruleId: 'WEB-DNS-DMARC-MISSING', checkId: 'dns-email', title: 'DMARC record not found for the domain', category: 'DNS & Email Security', severity: 'medium', verification: 'CONFIRMED', confidence: 0.86, cwe: 'CWE-290', endpoint: `TXT _dmarc.${domain}`,
      evidenceSummary: `No DMARC TXT record was returned for _dmarc.${domain}.`,
      evidenceRecords: [{ type: 'dns-txt', source: `TXT _dmarc.${domain}`, detail: 'No v=DMARC1 TXT record returned by the resolver.' }],
      explanation: 'DMARC tells receivers how to handle mail failing SPF/DKIM alignment and where to send reports. Without it, spoofed mail is more likely to reach recipients.',
      impact: 'Limited visibility and no enforcement against domain spoofing and phishing using this domain.',
      remediation: 'Publish a DMARC record (for example "v=DMARC1; p=none; rua=mailto:dmarc-reports@yourdomain") for monitoring, then move to p=quarantine and p=reject once alignment is verified.',
      references: ['https://www.rfc-editor.org/rfc/rfc7489', 'https://cwe.mitre.org/data/definitions/290.html'],
    });
  } else if (dmarc.status === 'none') {
    addFinding({
      ruleId: 'WEB-DNS-DMARC-MONITOR', checkId: 'dns-email', title: 'DMARC policy is monitor-only (p=none)', category: 'DNS & Email Security', severity: 'low', verification: 'CONFIRMED', confidence: 0.88, cwe: 'CWE-290', endpoint: `TXT _dmarc.${domain}`,
      evidenceSummary: `DMARC record observed: ${dmarc.record}`,
      evidenceRecords: [{ type: 'dns-txt', source: `TXT _dmarc.${domain}`, detail: dmarc.record }],
      explanation: 'A DMARC policy of p=none requests reports but does not ask receivers to quarantine or reject unaligned mail. It is a useful monitoring stage but enforces nothing.',
      impact: 'Spoofed messages may still be delivered; the domain remains exposed to phishing abuse.',
      remediation: 'After reviewing DMARC reports and confirming SPF/DKIM alignment, progress the policy to p=quarantine and then p=reject.',
      references: ['https://www.rfc-editor.org/rfc/rfc7489'],
    });
  } else if (dmarc.status === 'invalid') {
    addFinding({
      ruleId: 'WEB-DNS-DMARC-INVALID', checkId: 'dns-email', title: 'DMARC record is present but has no valid p= policy', category: 'DNS & Email Security', severity: 'medium', verification: 'CONFIRMED', confidence: 0.82, cwe: 'CWE-290', endpoint: `TXT _dmarc.${domain}`,
      evidenceSummary: `Malformed or incomplete DMARC record: ${dmarc.record}`,
      evidenceRecords: [{ type: 'dns-txt', source: `TXT _dmarc.${domain}`, detail: dmarc.record }],
      explanation: 'A DMARC record was found but no valid p=none|quarantine|reject policy could be parsed; receivers may ignore the record.',
      impact: 'DMARC enforcement and reporting may not work as intended.',
      remediation: 'Correct the DMARC syntax (v=DMARC1; p=quarantine or reject; rua=…) and validate it with an authorised checker.',
      references: ['https://www.rfc-editor.org/rfc/rfc7489'],
    });
  }
  if (dnssec.status === 'not-indicated') {
    addFinding({
      ruleId: 'WEB-DNS-DNSSEC-NOT-INDICATED', checkId: 'dns-email', title: 'DNSSEC signing not indicated for the domain', category: 'DNS & Email Security', severity: 'low', verification: 'POTENTIAL', confidence: 0.6, cwe: 'CWE-345', endpoint: `DS ${domain}`,
      evidenceSummary: `${dnssec.detail} Source: Cloudflare DNS-over-HTTPS probe.`,
      evidenceRecords: [{ type: 'dns-doh', source: 'Cloudflare DoH DS query', detail: dnssec.detail, url: `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=DS` }],
      explanation: 'No DS record was observed at the parent, which indicates DNSSEC is probably not enabled. Without DNSSEC, DNS answers cannot be cryptographically validated by validating resolvers.',
      impact: 'DNS spoofing and cache poisoning are harder to detect, increasing risk to resolution and email security.',
      remediation: 'Enable DNSSEC at the registrar and DNS provider, publish DS records at the parent, and verify with a DNSSEC validation tool.',
      references: ['https://www.rfc-editor.org/rfc/rfc4033', 'https://cwe.mitre.org/data/definitions/345.html'],
    });
  }
  const notes = [];
  if (dnssec.status === 'signed') notes.push(`DNSSEC: ${dnssec.detail}`);
  if (dnssec.status === 'unverified') notes.push(`DNSSEC could not be verified: ${dnssec.detail}`);
  notes.push(dkimFound ? `DKIM key found at selector "${dkimFound.selector}".` : `No DKIM key at common selectors (${selectors.join(', ')}); DKIM may use another selector, so this is not conclusive.`);
  if (spf.status === 'present' || spf.status === 'softfail' || spf.status === 'fail') notes.push(`SPF present (${spf.mechanism}); ${spf.lookupCount} lookup mechanism(s).`);
  if (dmarc.status === 'quarantine' || dmarc.status === 'reject') notes.push(`DMARC enforcing policy p=${dmarc.policy}.`);
  if (txtSources.includes('cloudflare-doh')) notes.push('TXT lookups used the Cloudflare DNS-over-HTTPS fallback because the local system resolver did not return TXT records.');
  return { dns, status: 'completed', detail: `TXT lookups for ${domain}${txtSources.length ? ` (${txtSources.join(', ')})` : ''}: SPF ${spf.status}, DMARC ${dmarc.status}, DKIM ${dkimFound ? 'found' : 'not found at common selectors'}, DNSSEC ${dnssec.status}. DNS depends on resolver state/provider.`, notes };
}

// ---------------------------------------------------------------------------
// TLS error classification
// ---------------------------------------------------------------------------
export function classifyTlsAuthError(error) {
  const e = String(error || '');
  if (/ALTNAME|HOSTNAME/i.test(e)) return { ruleId: 'WEB-TLS-HOSTNAME-MISMATCH', title: 'TLS certificate does not match the requested hostname', severity: 'high', cwe: 'CWE-295', explanation: 'The certificate is not valid for the requested hostname. Clients cannot trust that they reached the intended site.', remediation: 'Install a certificate whose Subject Alternative Name covers this exact hostname and ensure the correct certificate is served for the virtual host.' };
  if (/CERT_HAS_EXPIRED/i.test(e)) return { ruleId: 'WEB-TLS-EXPIRED', title: 'TLS certificate has expired', severity: 'high', cwe: 'CWE-295', explanation: 'The certificate validity period has ended, so clients cannot validate the identity of the site and will show warnings.', remediation: 'Renew and deploy a valid certificate and automate renewal with expiry monitoring.' };
  if (/CERT_NOT_YET_VALID/i.test(e)) return { ruleId: 'WEB-TLS-NOT-YET-VALID', title: 'TLS certificate is not yet valid', severity: 'medium', cwe: 'CWE-295', explanation: 'The certificate "not before" date is in the future; this may indicate a wrong server clock or mis-issuance.', remediation: 'Check server clock synchronisation and certificate validity dates; deploy a correctly dated certificate.' };
  if (/SELF_SIGNED/i.test(e)) return { ruleId: 'WEB-TLS-SELF-SIGNED', title: 'TLS certificate is self-signed and not trusted', severity: 'high', cwe: 'CWE-295', explanation: 'The server presents a self-signed certificate not anchored in a trusted certificate authority. Clients cannot validate the server identity without a custom exception.', remediation: 'For public sites deploy a certificate from a trusted CA. For a controlled lab target this finding is expected evidence.' };
  if (/UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER|CERT_UNTRUSTED|CERT_REVOKED|ERR_TLS_CERT|DEPTH_ZERO/i.test(e)) return { ruleId: 'WEB-TLS-UNTRUSTED', title: 'TLS certificate chain is not trusted', severity: 'high', cwe: 'CWE-295', explanation: 'The certificate chain could not be validated against trusted authorities. This may be an incomplete intermediate chain or an untrusted issuer.', remediation: 'Serve the complete certificate chain including intermediates, use a trusted CA and verify with an authorised TLS test.' };
  return { ruleId: 'WEB-TLS-VALIDATION-FAILED', title: 'TLS certificate validation failed', severity: 'high', cwe: 'CWE-295', explanation: 'The TLS certificate could not be validated by the Node.js trust store.', remediation: 'Verify the certificate chain, hostname and validity dates with an authorised TLS configuration review.' };
}

// ---------------------------------------------------------------------------
// Header findings
// ---------------------------------------------------------------------------
export function evaluateHeaderFindings({ analysis, isHttps, finalTarget, addFinding, notes }) {
  const L = analysis.lower;
  const csp = analysis.csp;
  const endpoint = finalTarget.path;
  if (!csp) {
    addFinding({ ruleId: 'WEB-HDR-CSP-MISSING', checkId: 'http-headers', title: 'Content-Security-Policy header is missing', category: 'HTTP Security Headers', severity: 'medium', verification: 'CONFIRMED', confidence: 0.95, cwe: 'CWE-693', endpoint, evidenceSummary: 'The response did not include a Content-Security-Policy header.', evidenceRecords: [{ type: 'http-header', source: `Response headers for ${endpoint}`, detail: 'content-security-policy: absent' }], explanation: 'CSP restricts where scripts, styles and other resources may load from and is a key defence-in-depth control against cross-site scripting and content injection. Its absence leaves the browser with permissive defaults.', impact: 'If an injection flaw exists, an attacker has fewer obstacles to loading malicious scripts or exfiltrating data.', remediation: "Define a restrictive Content-Security-Policy (default-src 'self'; script-src with hashes/nonces rather than unsafe-inline; object-src 'none'; base-uri 'self'; frame-ancestors 'none') and roll it out in report-only mode first.", references: HTTP_REF });
  } else {
    const weak = [];
    if (/unsafe-inline/i.test(csp)) weak.push('allows unsafe-inline');
    if (/unsafe-eval/i.test(csp)) weak.push('allows unsafe-eval');
    const dm = csp.match(/(?:default-src|script-src)\s+([^;]+)/i);
    if (dm && /(?:^|\s)\*(?:\s|$)|https?:\/\/(?:\s|$)/i.test(dm[1])) weak.push('uses a wildcard or broad scheme source');
    if (weak.length) {
      addFinding({ ruleId: 'WEB-HDR-CSP-WEAK', checkId: 'http-headers', title: `Content-Security-Policy is weak (${weak.join(', ')})`, category: 'HTTP Security Headers', severity: 'medium', verification: 'CONFIRMED', confidence: 0.84, cwe: 'CWE-693', endpoint, evidenceSummary: `Observed CSP ${weak.join('; ')}: ${String(csp).slice(0, 300)}`, evidenceRecords: [{ type: 'http-header', source: 'Content-Security-Policy', detail: String(csp).slice(0, 340) }], explanation: 'The CSP contains directives that weaken or bypass script restrictions (unsafe-inline, unsafe-eval or wildcard sources). This reduces protection if content injection occurs.', impact: 'Injected markup or scripts may execute or load resources from attacker-controlled origins despite the CSP.', remediation: 'Remove unsafe-inline/unsafe-eval and wildcard sources; use nonces or hashes for legitimate inline code and list explicit trusted origins. Refactor runtime code generation if unsafe-eval is required.', references: HTTP_REF });
    }
  }
  if (isHttps) {
    const hsts = L['strict-transport-security'];
    if (!hsts) {
      addFinding({ ruleId: 'WEB-HDR-HSTS-MISSING', checkId: 'http-headers', title: 'Strict-Transport-Security header is missing', category: 'HTTP Security Headers', severity: 'medium', verification: 'CONFIRMED', confidence: 0.94, cwe: 'CWE-319', endpoint, evidenceSummary: 'The HTTPS response did not include a Strict-Transport-Security header.', evidenceRecords: [{ type: 'http-header', source: 'Response headers over HTTPS', detail: 'strict-transport-security: absent' }], explanation: 'HSTS instructs browsers to use HTTPS exclusively for future requests, preventing SSL-stripping and downgrade attacks. Without it, a first visit over HTTP can be intercepted.', impact: 'Users may be downgraded to HTTP on hostile networks; cookies and credentials could be exposed before reaching HTTPS.', remediation: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains (consider preload once verified) and serve the site only over HTTPS.', references: ['https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html', 'https://cwe.mitre.org/data/definitions/319.html'] });
    } else {
      const mm = hsts.match(/max-age\s*=\s*(\d+)/i);
      const maxAge = mm ? Number(mm[1]) : null;
      notes.push(`HSTS: max-age=${maxAge ?? 'missing'}; includeSubDomains=${/includeSubDomains/i.test(hsts)}; preload=${/preload/i.test(hsts)}.`);
      if (maxAge === null || maxAge <= 0) {
        addFinding({ ruleId: 'WEB-HDR-HSTS-MAXAGE', checkId: 'http-headers', title: 'HSTS max-age is missing or zero', category: 'HTTP Security Headers', severity: 'medium', verification: 'CONFIRMED', confidence: 0.9, cwe: 'CWE-319', endpoint, evidenceSummary: `Strict-Transport-Security value: ${String(hsts).slice(0, 200)}`, evidenceRecords: [{ type: 'http-header', source: 'Strict-Transport-Security', detail: String(hsts).slice(0, 260) }], explanation: 'An HSTS header without a positive max-age does not instruct browsers to enforce HTTPS for any meaningful period.', impact: 'HSTS protection is effectively absent; downgrade attacks remain possible.', remediation: 'Set max-age=31536000 (one year) or longer, with includeSubDomains if all subdomains are HTTPS-ready.', references: ['https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html'] });
      } else if (maxAge < 15552000) {
        addFinding({ ruleId: 'WEB-HDR-HSTS-SHORT-MAXAGE', checkId: 'http-headers', title: 'HSTS max-age is shorter than six months', category: 'HTTP Security Headers', severity: 'low', verification: 'CONFIRMED', confidence: 0.86, cwe: 'CWE-319', endpoint, evidenceSummary: `HSTS max-age=${maxAge} seconds (less than 15552000 / 180 days).`, evidenceRecords: [{ type: 'http-header', source: 'Strict-Transport-Security', detail: String(hsts).slice(0, 260) }], explanation: 'A short HSTS lifetime provides only brief downgrade protection between visits.', impact: 'After max-age expires a browser may again attempt HTTP and be downgraded.', remediation: 'Increase max-age to at least 15552000 seconds, ideally 31536000, after confirming all subdomains support HTTPS.', references: ['https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html'] });
      }
    }
  }
  const xcto = L['x-content-type-options'];
  if (!xcto) addFinding({ ruleId: 'WEB-HDR-XCTO-MISSING', checkId: 'http-headers', title: 'X-Content-Type-Options header is missing', category: 'HTTP Security Headers', severity: 'medium', verification: 'CONFIRMED', confidence: 0.94, cwe: 'CWE-693', endpoint, evidenceSummary: 'The response did not include X-Content-Type-Options: nosniff.', evidenceRecords: [{ type: 'http-header', source: 'Response headers', detail: 'x-content-type-options: absent' }], explanation: 'Without nosniff, browsers may MIME-sniff responses and treat non-script content (for example uploaded text) as executable JavaScript or HTML.', impact: 'Content-sniffing attacks can turn harmless uploads or data responses into script execution.', remediation: 'Send X-Content-Type-Options: nosniff on all responses and set accurate Content-Type headers.', references: HTTP_REF });
  else if (xcto.trim().toLowerCase() !== 'nosniff') addFinding({ ruleId: 'WEB-HDR-XCTO-INVALID', checkId: 'http-headers', title: 'X-Content-Type-Options is not set to nosniff', category: 'HTTP Security Headers', severity: 'medium', verification: 'CONFIRMED', confidence: 0.88, cwe: 'CWE-693', endpoint, evidenceSummary: `Observed X-Content-Type-Options value: ${xcto.slice(0, 80)}`, evidenceRecords: [{ type: 'http-header', source: 'X-Content-Type-Options', detail: xcto.slice(0, 120) }], explanation: 'The only valid value for X-Content-Type-Options is "nosniff"; other values are ignored by browsers.', impact: 'MIME-sniffing protections are not active.', remediation: 'Set X-Content-Type-Options: nosniff exactly.', references: HTTP_REF });

  const xfo = L['x-frame-options'];
  const frameAncestors = Boolean(csp && /frame-ancestors/i.test(csp));
  if (!xfo && !frameAncestors) addFinding({ ruleId: 'WEB-HDR-XFO-MISSING', checkId: 'http-headers', title: 'Clickjacking protection is missing (no X-Frame-Options or CSP frame-ancestors)', category: 'HTTP Security Headers', severity: 'medium', verification: 'CONFIRMED', confidence: 0.92, cwe: 'CWE-1021', endpoint, evidenceSummary: 'Neither X-Frame-Options nor a CSP frame-ancestors directive was present.', evidenceRecords: [{ type: 'http-header', source: 'Response headers', detail: 'x-frame-options: absent; content-security-policy frame-ancestors: absent' }], explanation: 'The page can be embedded in an iframe on another site, enabling clickjacking (UI redressing) attacks that trick users into clicking hidden controls.', impact: 'Users may be induced to perform unintended actions such as changing settings or authorising transactions.', remediation: "Send Content-Security-Policy: frame-ancestors 'none' (or specific trusted origins) and X-Frame-Options: DENY (or SAMEORIGIN) for legacy clients.", references: ['https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html', 'https://cwe.mitre.org/data/definitions/1021.html'] });
  else if (xfo && !['DENY', 'SAMEORIGIN'].includes(xfo.trim().toUpperCase())) addFinding({ ruleId: 'WEB-HDR-XFO-WEAK', checkId: 'http-headers', title: 'X-Frame-Options uses a weak or obsolete value', category: 'HTTP Security Headers', severity: 'low', verification: 'CONFIRMED', confidence: 0.8, cwe: 'CWE-1021', endpoint, evidenceSummary: `Observed X-Frame-Options value: ${xfo.slice(0, 100)}`, evidenceRecords: [{ type: 'http-header', source: 'X-Frame-Options', detail: xfo.slice(0, 140) }], explanation: 'Only DENY and SAMEORIGIN are broadly supported; ALLOW-FROM is obsolete and unsupported by modern browsers.', impact: 'Framing protection may not be enforced consistently.', remediation: 'Use X-Frame-Options: DENY (or SAMEORIGIN) and/or CSP frame-ancestors.', references: ['https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html'] });

  const refPolicy = L['referrer-policy'];
  if (!refPolicy) addFinding({ ruleId: 'WEB-HDR-REFERRER-MISSING', checkId: 'http-headers', title: 'Referrer-Policy header is missing', category: 'HTTP Security Headers', severity: 'low', verification: 'CONFIRMED', confidence: 0.9, cwe: 'CWE-200', endpoint, evidenceSummary: 'The response did not include a Referrer-Policy header.', evidenceRecords: [{ type: 'http-header', source: 'Response headers', detail: 'referrer-policy: absent' }], explanation: 'Without a Referrer-Policy, browsers may send full URLs (including path/query data) in the Referer header to other origins.', impact: 'Sensitive path or query information can leak to third-party sites or analytics providers.', remediation: 'Set Referrer-Policy: strict-origin-when-cross-origin (or no-referrer for highly sensitive sites).', references: HTTP_REF });
  else if (/unsafe-url/i.test(refPolicy)) addFinding({ ruleId: 'WEB-HDR-REFERRER-UNSAFE', checkId: 'http-headers', title: 'Referrer-Policy is set to unsafe-url', category: 'HTTP Security Headers', severity: 'low', verification: 'CONFIRMED', confidence: 0.86, cwe: 'CWE-200', endpoint, evidenceSummary: `Observed Referrer-Policy value: ${refPolicy.slice(0, 80)}`, evidenceRecords: [{ type: 'http-header', source: 'Referrer-Policy', detail: refPolicy.slice(0, 120) }], explanation: 'unsafe-url sends the full URL (including path and query parameters) as the Referer on cross-origin requests.', impact: 'Sensitive data embedded in URLs can leak to third parties.', remediation: 'Use strict-origin-when-cross-origin or no-referrer.', references: HTTP_REF });

  if (!L['permissions-policy']) addFinding({ ruleId: 'WEB-HDR-PERMISSIONS-MISSING', checkId: 'http-headers', title: 'Permissions-Policy header is missing', category: 'HTTP Security Headers', severity: 'low', verification: 'CONFIRMED', confidence: 0.88, cwe: 'CWE-693', endpoint, evidenceSummary: 'The response did not include a Permissions-Policy header.', evidenceRecords: [{ type: 'http-header', source: 'Response headers', detail: 'permissions-policy: absent' }], explanation: 'Permissions-Policy lets the site explicitly disable browser features (camera, microphone, geolocation, payment) for the page and embedded frames.', impact: 'Injected content or third-party frames are less constrained in requesting powerful browser features.', remediation: 'Add a Permissions-Policy header disabling unused features, for example geolocation=(), camera=(), microphone=().', references: HTTP_REF });
  if (!L['cross-origin-resource-policy']) addFinding({ ruleId: 'WEB-HDR-CORP-MISSING', checkId: 'http-headers', title: 'Cross-Origin-Resource-Policy header not set', category: 'HTTP Security Headers', severity: 'informational', verification: 'INFORMATIONAL', confidence: 0.7, cwe: 'CWE-693', endpoint, evidenceSummary: 'Cross-Origin-Resource-Policy was not present. This is contextual hardening, not a vulnerability by itself.', evidenceRecords: [{ type: 'http-header', source: 'Response headers', detail: 'cross-origin-resource-policy: absent' }], explanation: 'CORP controls which origins may embed this resource. It is relevant for sensitive or non-public resources; many public sites legitimately omit it.', impact: 'Depending on content sensitivity, cross-origin embedding protections may be weaker than intended.', remediation: 'Consider Cross-Origin-Resource-Policy: same-origin or same-site for sensitive resources where cross-origin loading is not required.', references: HTTP_REF });
}

// ---------------------------------------------------------------------------
// Cookie findings (values already redacted by parseSetCookies)
// ---------------------------------------------------------------------------
export function evaluateCookieFindings({ cookies, endpoint, addFinding }) {
  let count = 0;
  for (const cookie of cookies) {
    const missing = [];
    if (!cookie.httpOnly) missing.push('HttpOnly');
    if (!cookie.secure) missing.push('Secure');
    if (!cookie.sameSite) missing.push('SameSite');
    const sessionish = /(?:^|[_.-])(?:session|sess|sid|auth|token|jwt|login)|connect\.sid|phpsessid|jsessionid|laravel_session/i.test(cookie.name);
    const attrs = `${cookie.name}=<redacted>; ${cookie.httpOnly ? 'HttpOnly; ' : ''}${cookie.secure ? 'Secure; ' : ''}${cookie.sameSite ? `SameSite=${cookie.sameSite}; ` : ''}${cookie.path ? `Path=${cookie.path}; ` : ''}${cookie.domain ? `Domain=${cookie.domain}` : ''}`.replace(/;\s*$/, '');
    if (missing.length > 0) {
      const onlySameSite = missing.length === 1 && missing[0] === 'SameSite';
      const severity = onlySameSite ? 'low' : sessionish ? 'high' : 'medium';
      const cwe = missing.includes('HttpOnly') ? 'CWE-1004' : 'CWE-614';
      count += 1;
      addFinding({
        ruleId: 'WEB-COOKIE-MISSING-ATTRS', checkId: 'cookies', dedupeKey: cookie.name, title: `Cookie "${cookie.name}" is missing ${missing.join(', ')}`, category: 'Cookie Security', severity, verification: 'CONFIRMED', confidence: 0.9, cwe, endpoint,
        evidenceSummary: `Set-Cookie observed for "${cookie.name}" (value redacted, length ${cookie.valueLength}) without ${missing.join(', ')}. Attributes observed: ${attrs}`,
        evidenceRecords: [{ type: 'http-cookie', source: 'Set-Cookie header (value redacted)', detail: attrs }],
        explanation: `The cookie "${cookie.name}" was set without ${missing.join(', ')}. ${missing.includes('HttpOnly') ? 'Without HttpOnly, scripts running in the page can read the cookie. ' : ''}${missing.includes('Secure') ? 'Without Secure, the cookie can be sent over unencrypted HTTP. ' : ''}${missing.includes('SameSite') ? 'Without SameSite, protection against cross-site request forgery is not explicitly declared. ' : ''}${sessionish ? 'The name suggests it may carry session or authentication state, increasing impact.' : 'This is an attribute weakness; exploitability depends on what the cookie contains.'}`,
        impact: sessionish ? 'If this cookie carries a session or token, script injection or network interception could lead to session or account compromise.' : 'Depending on the cookie content, scripts or network attackers may be able to read or transmit it.',
        remediation: 'Set session and authentication cookies with Secure, HttpOnly and SameSite=Lax or Strict (or None only when required, with Secure). Use opaque server-side session identifiers and rotate them after login.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html', `https://cwe.mitre.org/data/definitions/${cwe.replace('CWE-', '')}.html`],
      });
    }
    if (cookie.prefixViolations.length > 0) {
      count += 1;
      addFinding({ ruleId: 'WEB-COOKIE-PREFIX', checkId: 'cookies', dedupeKey: cookie.name, title: `Cookie "${cookie.name}" violates its ${cookie.prefix} prefix requirements`, category: 'Cookie Security', severity: 'medium', verification: 'CONFIRMED', confidence: 0.9, cwe: 'CWE-614', endpoint, evidenceSummary: `${cookie.prefixViolations.join('; ')}. Observed attributes: ${attrs}`, evidenceRecords: [{ type: 'http-cookie', source: 'Set-Cookie header (value redacted)', detail: attrs }], explanation: 'Cookie name prefixes enforce extra browser guarantees. A cookie violating its prefix will be rejected by compliant browsers, potentially breaking authentication or session persistence.', impact: 'Session cookies may be dropped or lose the intended prefix protection.', remediation: 'For __Host- cookies set Secure and Path=/ with no Domain; for __Secure- cookies set Secure and avoid Domain or use __Host-.', references: ['https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html'] });
    }
  }
  return count;
}

// ---------------------------------------------------------------------------
// Fingerprint & version disclosure findings
// ---------------------------------------------------------------------------
export function evaluateFingerprint({ technologies, commentEvidence, endpoint, addFinding, observations }) {
  let versionDisclosures = 0;
  for (const tech of technologies) {
    if (tech.version) {
      versionDisclosures += 1;
      addFinding({
        ruleId: 'WEB-INFO-VERSION-DISCLOSURE', checkId: 'fingerprinting', dedupeKey: tech.name.toLowerCase(), title: `Public version disclosure: ${tech.name} ${tech.version}`, category: 'Technology & Version Disclosure', severity: 'low', verification: 'CONFIRMED', confidence: 0.85, cwe: 'CWE-200', endpoint,
        evidenceSummary: `${tech.name} ${tech.version} observed through ${tech.sourceTypes.join(', ')}: ${tech.evidence.slice(0, 2).join(' · ')}`.slice(0, 300),
        evidenceRecords: tech.evidence.slice(0, 3).map((e) => ({ type: 'technology-fingerprint', source: tech.sourceTypes.join(', '), detail: e })),
        explanation: 'A specific component and version number are publicly disclosed. This does not itself make the site vulnerable, but it helps an attacker map the technology stack and select relevant exploits.',
        impact: 'Public version information can speed up reconnaissance and target selection; however, keeping software patched is more important than hiding versions.',
        remediation: 'Reduce unnecessary version banners (Server, X-Powered-By, generator meta tags, versioned asset filenames) where practical, and maintain a patch management process for every disclosed component.',
        references: ['https://cwe.mitre.org/data/definitions/200.html', 'https://owasp.org/www-project-top-ten/'],
        intelligenceSource: 'Public banner/asset observation',
      });
    } else {
      observations.push(`Technology fingerprint without version evidence: ${tech.name} (${tech.evidence[0]}).`);
    }
  }
  if (commentEvidence?.length) {
    addFinding({
      ruleId: 'WEB-INFO-HTML-COMMENTS', checkId: 'fingerprinting', title: 'HTML comments disclose build or version information', category: 'Technology & Version Disclosure', severity: 'low', verification: 'CONFIRMED', confidence: 0.8, cwe: 'CWE-200', endpoint,
      evidenceSummary: `${commentEvidence.length} HTML comment(s) contain version/build-style details: ${commentEvidence.slice(0, 2).join(' | ')}`.slice(0, 300),
      evidenceRecords: commentEvidence.slice(0, 3).map((c) => ({ type: 'html-comment', source: 'HTML source', detail: c })),
      explanation: 'Comments left in production HTML can reveal build numbers, versions or internal tooling names. This aids reconnaissance but is not a direct vulnerability.',
      impact: 'Attackers may learn which components or versions to target.',
      remediation: 'Strip build/version comments from production builds (minifiers/template settings) and avoid shipping internal notes to browsers.',
      references: ['https://cwe.mitre.org/data/definitions/200.html'],
      intelligenceSource: 'Public HTML comment',
    });
  }
  return versionDisclosures;
}

// ---------------------------------------------------------------------------
// Vulnerability intelligence findings
// ---------------------------------------------------------------------------
export async function evaluateVulnerabilityIntel({ technologies, w, fetchImpl, endpoint, addFinding, observations, limitations, ensureActive }) {
  let potential = 0;
  let checkedVersions = 0;
  const snapshotMatches = matchVulnerabilities(technologies);
  for (const match of snapshotMatches) {
    const v = match.vuln;
    const t = match.technology;
    potential += 1;
    addFinding({
      ruleId: v.id, checkId: 'vulnerability-intel', dedupeKey: `${t.name}-${t.version}`.toLowerCase(), title: `Potential vulnerable component: ${t.name} ${t.version} (${v.cve})`, category: 'Known Vulnerability Intelligence', severity: v.severity, verification: 'POTENTIAL', confidence: 0.72, cwe: v.cwe, cve: v.cve, cvss: v.cvss, endpoint: t.endpoints?.[0] || endpoint,
      evidenceSummary: `Version evidence: ${t.name} ${t.version} observed via ${t.sourceTypes.join(', ')} (${t.evidence.slice(0, 2).join('; ')}). This version falls in the affected range (${v.affected}) for ${v.cve}. Advisory: ${v.title}`.slice(0, 420),
      evidenceRecords: [{ type: 'version-evidence', source: t.sourceTypes.join(', '), detail: t.evidence.slice(0, 2).join(' | ') }, { type: 'advisory-match', source: WEBSITE_VULN_SNAPSHOT_META.label, detail: `${v.id} · ${v.cve} · ${v.advisory} · fixed in ${v.fixed}` }],
      explanation: `A publicly observed version of ${t.name} (${t.version}) matches the affected range for ${v.cve}. This is a POTENTIAL match based on version evidence only: the website might not load the vulnerable feature, might backport fixes, or the asset filename could be misleading. It does not confirm that this site is exploitable.`,
      impact: v.severity === 'medium' ? 'If the vulnerable component is reachable and used as described in the advisory, an attacker could potentially execute script or manipulate page content in a victim’s browser.' : 'If the affected component is reachable as described in the advisory, an attacker might be able to exploit it. Confirm usage and version on the server before acting.',
      remediation: v.remediation,
      references: [...v.references],
      intelligenceSource: WEBSITE_VULN_SNAPSHOT_META.label,
    });
  }
  const versionedTech = technologies.filter((t) => t.version);
  checkedVersions = versionedTech.length;

  // Optional live OSV enrichment for recognised npm packages (explicitly enabled via env)
  if (w.osvLive) {
    const packageable = versionedTech.filter((t) => /^(?:jquery|bootstrap)$/i.test(t.name));
    for (const tech of packageable) {
      ensureActive();
      const osv = await queryOsv({ packageName: tech.name.toLowerCase(), version: tech.version, fetchImpl, timeoutMs: 5000, url: w.osvUrl });
      if (osv.error) {
        observations.push(`OSV live lookup for ${tech.name} ${tech.version} failed: ${osv.error}. The bundled snapshot results were still used.`);
        limitations.push('OSV live vulnerability lookup failed for at least one technology; only the bundled advisory snapshot was applied.');
        continue;
      }
      const osvFindings = osvMatchesToFindings([{ tech: { ...tech, sourceEndpoint: tech.endpoints?.[0] || endpoint }, osv }]);
      for (const f of osvFindings) {
        potential += 1;
        addFinding({ ...f, checkId: 'vulnerability-intel', intelligenceSource: 'OSV live lookup (api.osv.dev)' });
      }
      if (osv.vulns.length) observations.push(`OSV live lookup returned ${osv.vulns.length} advisory record(s) for ${tech.name} ${tech.version}.`);
    }
  }

  let detail;
  if (versionedTech.length === 0) detail = 'No verifiable technology versions were observed, so no version-based vulnerability matching was possible. This is not a pass.';
  else detail = `Checked ${checkedVersions} versioned technology indicator(s) against the bundled snapshot${w.osvLive ? ' and optional OSV live lookup' : ''}: ${potential} potential match(es). Version-based matches are POTENTIAL leads, never confirmation of exploitability.`;
  return { detail, potential, snapshotMatches: snapshotMatches.length };
}


function summariseState(state, status, error) {
  const findings = sortFindings(state.findings);
  const checks = WEBSITE_CHECK_DEFS.map((def) => {
    const c = state.checkMap.get(def.id) || { id: def.id, label: def.label, status: 'not-tested', detail: 'Not reached.' };
    return { id: def.id, label: def.label, status: c.status, detail: c.detail, findingsCount: findings.filter((f) => f.checkId === def.id).length };
  });
  const coverage = computeCoverage(checks);
  const score = status === 'completed' ? computeWebsiteScore(findings, coverage, { cancelled: false }) : null;
  const confirmed = findings.filter((f) => f.verification === 'CONFIRMED').length;
  const potential = findings.filter((f) => f.verification === 'POTENTIAL').length;
  const informational = findings.filter((f) => f.verification === 'INFORMATIONAL').length;
  const sevSummary = ['critical', 'high', 'medium', 'low', 'informational']
    .map((s) => [s, findings.filter((f) => f.severity === s).length])
    .filter(([, n]) => n > 0)
    .map(([s, n]) => `${n} ${s}`)
    .join(', ');
  const top = findings.filter((f) => f.severity !== 'informational').slice(0, 3).map((f) => f.title);
  let evidenceSummary;
  if (status === 'completed') {
    evidenceSummary = `${state.target?.origin || 'Target'}: ${findings.length} finding(s) (${sevSummary || 'none'}) — ${confirmed} confirmed, ${potential} potential, ${informational} informational. Security score ${score.value}/100 (${score.rating}); coverage ${coverage.percent}% (${coverage.completed}/${coverage.planned} checks completed).${top.length ? ` Priority findings: ${top.join('; ')}.` : ' No qualifying findings were raised by the completed checks.'}`;
  } else if (status === 'cancelled') {
    evidenceSummary = `Assessment of ${state.target?.origin || 'the target'} was cancelled before all checks completed. ${findings.length} partial finding(s) were collected for transparency; no security score was produced.`;
  } else {
    evidenceSummary = `Assessment of ${state.target?.origin || 'the target'} did not complete: ${error?.message || 'unknown error'}. ${findings.length} partial finding(s) were recorded; no security score was produced.`;
  }
  const limitations = [...state.limitations];
  if (status === 'cancelled') limitations.push('The assessment was cancelled by the user before all checks completed; partial findings may be incomplete and no score is provided.');
  if (status === 'failed') limitations.push('The assessment failed before all checks completed; partial findings may be incomplete and no score is provided.');
  return {
    status,
    error: error || null,
    startedAt: state.startedAt,
    completedAt: nowIso(),
    durationMs: Math.max(0, Date.now() - state.startMs),
    title: state.title,
    target: state.target,
    environment: state.environment,
    checks,
    findings,
    technologies: state.technologies,
    headers: state.headers,
    cookies: state.cookies,
    tls: state.tls,
    dns: state.dns,
    exposure: state.exposure,
    redirects: state.redirects,
    observations: state.observations,
    limitations,
    coverage,
    score,
    evidenceSummary,
    vulnerabilitySnapshot: WEBSITE_VULN_SNAPSHOT_META,
  };
}

function sleepShort(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function runWebsiteAssessment({ assessment, config, resolver = dns, fetchImpl = globalThis.fetch, signal, isCancelled, onProgress }) {
  const w = config.websiteLab || config;
  const labMode = Boolean(w.labMode);
  const allowedLabPorts = w.allowedLabPorts || null;
  const startMs = Date.now();
  const startedAt = nowIso();
  const deadline = startMs + (w.scanTimeoutMs || 45000);
  const checkMap = new Map(WEBSITE_CHECK_DEFS.map((d) => [d.id, { id: d.id, label: d.label, status: 'not-tested', detail: 'Not reached.' }]));
  const state = {
    startMs,
    startedAt,
    environment: labMode ? 'local-lab' : 'public',
    target: null,
    title: null,
    checkMap,
    findings: [],
    technologies: [],
    headers: { observed: {}, security: [], notes: [] },
    cookies: [],
    tls: null,
    dns: { applicable: false, spf: null, dmarc: null, dkim: null, dnssec: null, records: {} },
    exposure: { sensitivePaths: [], directories: [], sourceMaps: [], robots: null },
    redirects: [],
    observations: [],
    limitations: [...WEBSITE_LIMITATIONS],
    httpRedirectToHttps: null,
    httpsAvailability: null,
  };
  const makeFinding = createFindingFactory();
  const addFinding = (input) => {
    const f = makeFinding(input);
    state.findings.push(f);
    return f;
  };
  const setCheck = (id, status, detail) => {
    const c = checkMap.get(id);
    if (c) {
      c.status = status;
      c.detail = detail;
    }
  };
  const emit = (stage, progress, message) => {
    try {
      onProgress?.({ stage, stageLabel: WEBSITE_CHECK_DEFS.find((d) => d.id === stage)?.label || stage, progress, message, timestamp: nowIso() });
    } catch {
      /* progress must never break the scan */
    }
  };
  const cancelled = () => Boolean(signal?.aborted || isCancelled?.());
  const ensureActive = () => {
    if (cancelled()) throw new SafetyError(499, 'CANCELLED', 'Assessment cancelled.');
    if (Date.now() > deadline) throw Object.assign(new Error(`Assessment exceeded the ${Math.round((w.scanTimeoutMs || 45000) / 1000)} second duration limit.`), { code: 'SCAN_TIMEOUT', status: 504 });
  };
  const requestOptions = (extra = {}) => {
    ensureActive();
    const { timeoutMs = w.requestTimeoutMs || 10000, ...rest } = extra;
    const remaining = deadline - Date.now();
    if (remaining < 350) throw Object.assign(new Error('Assessment time limit reached before this request could start.'), { code: 'SCAN_TIMEOUT', status: 504 });
    return {
      labMode,
      allowedLabPorts,
      resolver,
      signal,
      minRequestIntervalMs: w.minRequestIntervalMs ?? 180,
      timeoutMs: Math.max(350, Math.min(timeoutMs, remaining)),
      ...rest,
    };
  };

  try {
    // 1) Target validation and pinned DNS resolution
    emit('target-validation', 5, 'Validating target URL and DNS safety policy…');
    ensureActive();
    const baseTarget = normaliseTarget(assessment.target?.href || assessment.target?.input, { labMode, allowedLabPorts });
    const initialResolved = await resolveAndValidate(baseTarget, { labMode, resolver });
    state.target = {
      input: assessment.target?.input || baseTarget.href,
      href: baseTarget.href,
      origin: originForTarget(baseTarget),
      scheme: baseTarget.scheme,
      hostname: baseTarget.hostname,
      port: baseTarget.port,
      path: baseTarget.path,
      isLabTarget: labMode && baseTarget.isLabTarget,
      resolvedIps: initialResolved.ips,
      rangeSummary: initialResolved.ranges.map((r) => `${r.ip} (${r.range})`),
      policy: labMode ? 'Loopback-only controlled laboratory mode' : 'Public unicast only; SSRF protections active',
    };
    setCheck('target-validation', 'completed', `Target accepted under ${labMode ? 'the loopback laboratory policy' : 'the public-target SSRF policy'}. Resolved to ${initialResolved.ips.length} address(es): ${initialResolved.ranges.map((r) => r.ip).join(', ')}. Connections are pinned to validated IPs.`);

    // 2) Homepage request with manual, revalidated redirects
    emit('target-validation', 12, 'Requesting homepage with per-redirect validation and DNS pinning…');
    const home = await safeRequest(baseTarget, requestOptions({ method: 'GET', readBody: true, maxBytes: w.maxResponseBytes || 512 * 1024, followRedirects: true, maxRedirects: w.maxRedirects || 5, timeoutMs: w.requestTimeoutMs || 10000 }));
    ensureActive();
    const finalTarget = home.requestTarget || normaliseTarget(home.finalUrl, { labMode, allowedLabPorts });
    const effectiveIsHttps = finalTarget.scheme === 'https:' || Boolean(home.tls);
    state.target.finalUrl = home.finalUrl;
    state.target.effectiveScheme = finalTarget.scheme;
    state.target.effectiveOrigin = originFromFinal(finalTarget);
    state.target.redirected = (home.redirects || []).length > 0;
    state.redirects = (home.redirects || []).map((r) => ({ from: r.from, to: r.to, status: r.status, blocked: Boolean(r.blocked) }));
    state.title = titleFromHtml(home.body);
    if (state.title) state.observations.push(`HTML title: “${state.title}”.`);

    if ((home.redirects || []).some((r) => r.from.startsWith('https:') && r.to.startsWith('http:'))) {
      addFinding({
        ruleId: 'WEB-REDIRECT-HTTPS-DOWNGRADE', checkId: 'https-tls', title: 'Redirect chain downgrades from HTTPS to HTTP', category: 'HTTPS & TLS', severity: 'high', verification: 'CONFIRMED', confidence: 0.93, cwe: 'CWE-319', endpoint: home.finalUrl,
        evidenceSummary: `Redirect chain: ${home.redirects.map((r) => `${r.status} ${r.from} → ${r.to}`).join(' | ')}`.slice(0, 480),
        evidenceRecords: [{ type: 'redirect-chain', source: 'HTTP Location headers', detail: home.redirects.map((r) => `${r.status}: ${r.from} → ${r.to}`).join('\n') }],
        explanation: 'An HTTPS URL redirected the client to a plaintext HTTP URL, exposing subsequent requests and data to interception or modification.',
        impact: 'An attacker on the network path could read or alter traffic after the downgrade.',
        remediation: 'Redirect only to HTTPS URLs, remove HTTP redirect targets, deploy HSTS with a long max-age/includeSubDomains, and test redirect rules.',
        references: ['https://cwe.mitre.org/data/definitions/319.html', 'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
      });
    }
    if (home.blockedRedirect) {
      addFinding({
        ruleId: 'WEB-REDIRECT-BLOCKED', checkId: 'https-tls', title: 'Redirect target blocked by the assessment safety policy', category: 'Redirects & Safety', severity: 'medium', verification: 'CONFIRMED', confidence: 0.86, cwe: 'CWE-601', endpoint: home.blockedRedirect.to || home.finalUrl,
        evidenceSummary: `HTTP ${home.statusCode} redirect to ${String(home.blockedRedirect.to).slice(0, 170)} was not followed: ${home.blockedRedirect.reason}`.slice(0, 400),
        evidenceRecords: [{ type: 'redirect', source: 'HTTP Location header', detail: `Blocked redirect to ${home.blockedRedirect.to} (${home.blockedRedirect.code}); destination not contacted.` }],
        explanation: 'The target responded with a redirect to a destination the scanner safety policy refuses to contact (private, loopback, link-local or restricted-port). The redirect was observed but not followed.',
        impact: 'Redirects to internal or restricted destinations can indicate misconfiguration or SSRF-like behaviour; the destination was not contacted so its risk is unverified.',
        remediation: 'Review redirect logic. Redirect only to intended public destinations and validate redirect targets server-side.',
        references: ['https://cwe.mitre.org/data/definitions/601.html'],
      });
      state.observations.push(`Redirect to ${home.blockedRedirect.to} was blocked and not followed by safety policy.`);
    }
    if (home.redirectError) {
      addFinding({
        ruleId: 'WEB-REDIRECT-LIMIT', checkId: 'https-tls', title: 'Redirect chain exceeded the configured limit', category: 'Redirects & Safety', severity: 'low', verification: 'POTENTIAL', confidence: 0.8, cwe: 'CWE-601', endpoint: home.finalUrl,
        evidenceSummary: `${home.redirectError.message} (${state.redirects.length} redirects observed).`,
        evidenceRecords: [{ type: 'redirect-chain', source: 'HTTP Location headers', detail: home.redirectError.message }],
        explanation: 'The assessment stopped following redirects after the configured maximum. Long or looping chains are fragile and can hide security-control gaps.',
        impact: 'Clients may fail or be redirected unexpectedly; caching and security headers may be misapplied across hops.',
        remediation: 'Simplify redirect rules, remove loops and redirect HTTP directly to the canonical HTTPS URL in one hop.',
        references: ['https://cwe.mitre.org/data/definitions/601.html'],
      });
    }

    // 3) DNS & email policy
    emit('dns-email', 22, 'Running DNS and email policy checks (SPF, DMARC, DKIM selectors, DNSSEC)…');
    ensureActive();
    const dnsApplicable = !baseTarget.isIp && !(labMode && (baseTarget.hostname === 'localhost' || baseTarget.isLabTarget));
    if (!dnsApplicable) {
      setCheck('dns-email', 'not-tested', labMode ? 'Local laboratory loopback target has no public domain DNS email policy records to evaluate.' : 'Target is an IP address; SPF/DMARC/DKIM/DNSSEC domain policies are not applicable.');
      state.dns = { applicable: false, reason: 'IP or loopback laboratory target has no domain email-policy records.', spf: null, dmarc: null, dkim: null, dnssec: null, records: {} };
    } else {
      const dnsResult = await evaluateDns({ domain: baseTarget.hostname, resolver, fetchImpl, addFinding, ensureActive });
      state.dns = dnsResult.dns;
      setCheck('dns-email', dnsResult.status, dnsResult.detail);
      for (const note of dnsResult.notes || []) state.observations.push(note);
      if (dnsResult.systemicFailure) state.limitations.push('DNS checks could not be completed by the local resolver; SPF, DMARC, DKIM and DNSSEC were not evaluated.');
    }

    // 4) HTTPS, TLS & certificate
    emit('https-tls', 35, 'Evaluating HTTPS availability, certificate validity and transport security…');
    ensureActive();
    if (finalTarget.scheme === 'http:') {
      state.tls = { available: false, httpsUsed: false, note: 'Homepage response was delivered over plaintext HTTP.' };
      addFinding({
        ruleId: 'WEB-TRANSPORT-HTTP', checkId: 'https-tls', title: 'Website content is served over unencrypted HTTP', category: 'HTTPS & TLS', severity: 'high', verification: 'CONFIRMED', confidence: 0.97, cwe: 'CWE-319', endpoint: home.finalUrl,
        evidenceSummary: `GET ${home.finalUrl} returned HTTP ${home.statusCode} over plaintext HTTP (no TLS).`,
        evidenceRecords: [{ type: 'http-response', source: 'Direct HTTP request', detail: `scheme=http; status=${home.statusCode}; no TLS metadata present.` }],
        explanation: 'The assessed page was delivered without TLS. Anyone on the network path can read or modify the response, and users cannot verify they are talking to the intended site.',
        impact: 'Credential theft, session hijacking, content injection and eavesdropping are possible on untrusted networks.',
        remediation: 'Serve all content over HTTPS with a valid certificate, redirect every HTTP request to HTTPS (301), enable HSTS and update links/assets to HTTPS.',
        references: ['https://cwe.mitre.org/data/definitions/319.html', 'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
      });
      const httpsProbePort = labMode ? finalTarget.port : 443;
      const httpsProbeUrl = `https://${hostForUrl(finalTarget.hostname)}${httpsProbePort === 443 ? '' : `:${httpsProbePort}`}${finalTarget.path || '/'}`;
      try {
        const probe = await safeRequest(httpsProbeUrl, requestOptions({ method: 'HEAD', readBody: false, followRedirects: false, timeoutMs: Math.min(w.requestTimeoutMs || 10000, 6000) }));
        ensureActive();
        state.httpsAvailability = { available: true, url: httpsProbeUrl, statusCode: probe.statusCode, tlsAuthorized: probe.tls?.authorized ?? null, protocol: probe.tls?.protocol || null };
        state.observations.push(`HTTPS endpoint reacted on port ${httpsProbePort} (HTTP ${probe.statusCode}); TLS handshake completed${probe.tls?.authorized === false ? ' but the certificate was not trusted' : ''}.`);
      } catch (err) {
        if (err?.code === 'CANCELLED') throw err;
        state.httpsAvailability = { available: false, url: httpsProbeUrl, error: err?.message || 'HTTPS probe failed.' };
        state.observations.push(`HTTPS probe on port ${httpsProbePort} did not produce a usable HTTPS response: ${err?.message || 'connection/TLS failure'}.`);
      }
      setCheck('https-tls', 'completed', `Plaintext HTTP service confirmed (HTTP ${home.statusCode}). HTTPS probe on port ${httpsProbePort}: ${state.httpsAvailability.available ? `responded HTTP ${state.httpsAvailability.statusCode}` : 'no usable TLS response'}.`);
    } else {
      const tls = home.tls || null;
      const cert = tls?.cert || null;
      state.tls = {
        available: true,
        httpsUsed: true,
        authorized: tls?.authorized === true,
        authorizationError: tls?.authorizationError || null,
        protocol: tls?.protocol || null,
        cipher: tls?.cipher || null,
        certificate: cert
          ? { subjectCN: cert.subject?.CN || null, issuerCN: cert.issuer?.CN || null, issuerO: cert.issuer?.O || null, validFrom: cert.validFrom || null, validTo: cert.validTo || null, subjectAltName: cert.subjectAltName ? String(cert.subjectAltName).slice(0, 300) : null, fingerprint256: cert.fingerprint256 || null }
          : null,
        chainValidated: tls?.authorized === true,
        note: 'Certificate chain validation uses the Node.js trust store. Certificate transparency, revocation and external TLS configuration scanners were not performed.',
      };
      if (state.target.scheme === 'http:') state.observations.push('The submitted HTTP target redirected to HTTPS; the final response was delivered over TLS.');
      const seenTls = new Set();
      if (tls && tls.authorized === false) {
        const info = classifyTlsAuthError(tls.authorizationError);
        seenTls.add(info.ruleId);
        addFinding({
          ruleId: info.ruleId, checkId: 'https-tls', title: info.title, category: 'HTTPS & TLS', severity: info.severity, verification: 'CONFIRMED', confidence: 0.93, cwe: info.cwe, endpoint: home.finalUrl,
          evidenceSummary: `TLS certificate validation failed: ${tls.authorizationError || 'unknown error'}${cert ? ` · subject CN: ${cert.subject?.CN || 'n/a'} · issuer CN: ${cert.issuer?.CN || 'n/a'}` : ''}`.slice(0, 400),
          evidenceRecords: [{ type: 'tls-certificate', source: 'Node.js TLS handshake', detail: `authorized=${Boolean(tls.authorized)}; authorizationError=${tls.authorizationError || 'none'}; subject=${JSON.stringify(cert?.subject || {})}; issuer=${JSON.stringify(cert?.issuer || {})}; validFrom=${cert?.validFrom || 'n/a'}; validTo=${cert?.validTo || 'n/a'}` }],
          explanation: info.explanation,
          impact: 'Clients cannot reliably authenticate the server; browsers show warnings and trained users may bypass them, while machine clients may refuse to connect.',
          remediation: info.remediation,
          references: ['https://cwe.mitre.org/data/definitions/295.html', 'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
        });
      } else if (tls && tls.authorized === true) {
        state.observations.push('TLS certificate chain validated successfully against the Node.js trust store.');
      }
      if (cert) {
        const validTo = cert.validTo ? new Date(cert.validTo) : null;
        const validFrom = cert.validFrom ? new Date(cert.validFrom) : null;
        const now = Date.now();
        if (validTo && !Number.isNaN(validTo.getTime())) {
          const days = Math.ceil((validTo.getTime() - now) / 86_400_000);
          state.tls.certificate.daysUntilExpiry = days;
          if (days < 0 && !seenTls.has('WEB-TLS-EXPIRED')) {
            seenTls.add('WEB-TLS-EXPIRED');
            addFinding({
              ruleId: 'WEB-TLS-EXPIRED', checkId: 'https-tls', title: 'TLS certificate has expired', category: 'HTTPS & TLS', severity: 'high', verification: 'CONFIRMED', confidence: 0.97, cwe: 'CWE-295', endpoint: home.finalUrl,
              evidenceSummary: `Certificate expired on ${cert.validTo} (${Math.abs(days)} day(s) ago). Subject: ${cert.subject?.CN || 'n/a'}; issuer: ${cert.issuer?.CN || 'n/a'}.`,
              evidenceRecords: [{ type: 'tls-certificate', source: 'X.509 validity fields', detail: `notAfter=${cert.validTo}; subject=${cert.subject?.CN || 'n/a'}; issuer=${cert.issuer?.CN || 'n/a'}` }],
              explanation: 'The certificate is outside its validity window, so clients cannot trust the server identity.',
              impact: 'Browsers and clients show certificate errors; users may bypass warnings, and encrypted traffic can be intercepted after acceptance.',
              remediation: 'Renew the certificate and automate renewal with expiry monitoring.',
              references: ['https://cwe.mitre.org/data/definitions/295.html'],
            });
          } else if (days >= 0 && days <= 14) {
            addFinding({
              ruleId: 'WEB-TLS-EXPIRING-SOON', checkId: 'https-tls', title: `TLS certificate expires soon (${days} day${days === 1 ? '' : 's'})`, category: 'HTTPS & TLS', severity: 'low', verification: 'CONFIRMED', confidence: 0.95, cwe: 'CWE-298', endpoint: home.finalUrl,
              evidenceSummary: `Certificate validTo ${cert.validTo}; ${days} day(s) until expiry at assessment time.`,
              evidenceRecords: [{ type: 'tls-certificate', source: 'X.509 validity fields', detail: `notAfter=${cert.validTo}; daysRemaining=${days}` }],
              explanation: 'The certificate is valid now but will expire soon; missed renewal breaks trust and causes outages or trains users to bypass warnings.',
              impact: 'Service disruption and trust warnings if renewal is missed.',
              remediation: 'Renew before expiry and automate renewal with monitoring/alerts.',
              references: ['https://cwe.mitre.org/data/definitions/298.html'],
            });
          }
        }
        if (validFrom && !Number.isNaN(validFrom.getTime()) && validFrom.getTime() > now && !seenTls.has('WEB-TLS-NOT-YET-VALID')) {
          seenTls.add('WEB-TLS-NOT-YET-VALID');
          addFinding({
            ruleId: 'WEB-TLS-NOT-YET-VALID', checkId: 'https-tls', title: 'TLS certificate is not yet valid', category: 'HTTPS & TLS', severity: 'medium', verification: 'CONFIRMED', confidence: 0.92, cwe: 'CWE-295', endpoint: home.finalUrl,
            evidenceSummary: `Certificate notBefore ${cert.validFrom} is in the future relative to assessment time.`,
            evidenceRecords: [{ type: 'tls-certificate', source: 'X.509 validity fields', detail: `notBefore=${cert.validFrom}` }],
            explanation: 'The certificate validity start date is in the future, likely due to clock skew or mis-issuance.',
            impact: 'Clients may reject the certificate until its notBefore time.',
            remediation: 'Check server clock synchronisation and certificate issuance dates; deploy a correctly dated certificate.',
            references: ['https://cwe.mitre.org/data/definitions/295.html'],
          });
        }
      }
      if (tls?.protocol) {
        const proto = String(tls.protocol);
        if (/^TLSv1(?:\.0|\.1)?$/.test(proto)) {
          addFinding({
            ruleId: 'WEB-TLS-OBSOLETE-PROTOCOL', checkId: 'https-tls', title: `Obsolete TLS protocol negotiated (${proto})`, category: 'HTTPS & TLS', severity: 'medium', verification: 'CONFIRMED', confidence: 0.92, cwe: 'CWE-326', endpoint: home.finalUrl,
            evidenceSummary: `Negotiated protocol: ${proto}; cipher: ${tls.cipher || 'unknown'}.`,
            evidenceRecords: [{ type: 'tls-protocol', source: 'TLS handshake', detail: `protocol=${proto}; cipher=${tls.cipher || 'unknown'}` }],
            explanation: 'TLS 1.0 and 1.1 are deprecated and lack modern cryptographic protections.',
            impact: 'Traffic may be vulnerable to known downgrade and cryptographic attacks.',
            remediation: 'Disable TLS 1.0/1.1 and require TLS 1.2 or preferably TLS 1.3 with modern cipher suites.',
            references: ['https://cwe.mitre.org/data/definitions/326.html'],
          });
        } else if (['TLSv1.2', 'TLSv1.3'].includes(proto)) {
          state.observations.push(`TLS protocol negotiated: ${proto}${tls.cipher ? ` · cipher ${tls.cipher}` : ''}.`);
        }
      }
      if (tls?.cipher && /(?:^|[-_])(?:RC4|3DES|DES|NULL|EXPORT|MD5)(?:[-_]|$)/i.test(tls.cipher)) {
        addFinding({
          ruleId: 'WEB-TLS-WEAK-CIPHER', checkId: 'https-tls', title: `Weak TLS cipher suite negotiated (${tls.cipher})`, category: 'HTTPS & TLS', severity: 'medium', verification: 'CONFIRMED', confidence: 0.86, cwe: 'CWE-327', endpoint: home.finalUrl,
          evidenceSummary: `TLS handshake negotiated ${tls.cipher} using ${tls.protocol || 'unknown protocol'}.`,
          evidenceRecords: [{ type: 'tls-cipher', source: 'TLS handshake', detail: `cipher=${tls.cipher}; protocol=${tls.protocol || 'unknown'}` }],
          explanation: 'The negotiated cipher suite uses weak or obsolete cryptographic primitives.',
          impact: 'Encrypted traffic may be susceptible to decryption or tampering.',
          remediation: 'Prefer modern AEAD cipher suites and disable RC4, 3DES, DES, NULL, export and MD5-based suites.',
          references: ['https://cwe.mitre.org/data/definitions/327.html'],
        });
      }
      if (!labMode && finalTarget.port === 443) {
        const httpUrl = `http://${hostForUrl(finalTarget.hostname)}${finalTarget.path && finalTarget.path !== '/' ? finalTarget.path : '/'}`;
        try {
          const httpProbe = await safeRequest(httpUrl, requestOptions({ method: 'HEAD', readBody: false, followRedirects: true, maxRedirects: 3, timeoutMs: Math.min(w.requestTimeoutMs || 10000, 6000) }));
          ensureActive();
          const endedHttps = String(httpProbe.finalUrl || '').startsWith('https://');
          state.httpRedirectToHttps = { httpsRedirectObserved: endedHttps, httpUrl, finalUrl: httpProbe.finalUrl, statusCode: httpProbe.statusCode, redirects: httpProbe.redirects || [] };
          if (endedHttps) state.observations.push(`Plain HTTP request redirected to HTTPS (${(httpProbe.redirects || []).map((r) => r.status).join(' → ') || 'final redirect'}).`);
          else if (httpProbe.statusCode >= 200 && httpProbe.statusCode < 300) {
            addFinding({
              ruleId: 'WEB-TRANSPORT-NO-HTTPS-REDIRECT', checkId: 'https-tls', title: 'Plain HTTP endpoint responds without redirecting to HTTPS', category: 'HTTPS & TLS', severity: 'high', verification: 'CONFIRMED', confidence: 0.9, cwe: 'CWE-319', endpoint: httpUrl,
              evidenceSummary: `HEAD ${httpUrl} returned HTTP ${httpProbe.statusCode} over plaintext HTTP without redirecting to HTTPS.`,
              evidenceRecords: [{ type: 'http-response', source: 'Direct HTTP request', detail: `scheme=http; status=${httpProbe.statusCode}; finalUrl=${httpProbe.finalUrl}` }],
              explanation: 'The site is available over HTTPS, but its HTTP endpoint still serves content instead of redirecting. Clients that use the HTTP address can be exposed to downgrade and interception attacks.',
              impact: 'Initial requests, cookies without Secure and credentials submitted before any redirect could be intercepted or modified.',
              remediation: 'Configure the HTTP listener to return a 301 redirect to the canonical HTTPS URL and enable HSTS with includeSubDomains.',
              references: ['https://cwe.mitre.org/data/definitions/319.html'],
            });
          } else {
            state.observations.push(`Plain HTTP probe returned HTTP ${httpProbe.statusCode} (no HTTPS redirect observed); it did not serve a success response.`);
          }
        } catch (err) {
          if (err?.code === 'CANCELLED') throw err;
          state.httpRedirectToHttps = { httpsRedirectObserved: null, httpUrl, error: err?.message || 'HTTP probe failed.' };
          state.observations.push(`Plain HTTP redirect check could not complete: ${err?.message || 'connection failed'}.`);
        }
      } else if (labMode) {
        state.observations.push('HTTP-to-HTTPS redirect check was not tested on the local laboratory target (non-standard loopback port).');
      }
      setCheck('https-tls', 'completed', `HTTPS reachable; certificate ${state.tls.authorized ? 'validated' : `not trusted (${state.tls.authorizationError || 'validation error'})`}${state.tls.protocol ? `; negotiated ${state.tls.protocol}` : ''}.${state.httpRedirectToHttps ? ` Plain HTTP probe: ${state.httpRedirectToHttps.httpsRedirectObserved ? 'redirects to HTTPS' : state.httpRedirectToHttps.error ? 'probe failed' : 'no HTTPS redirect'}.` : ''}`);
    }

    // 5) HTTP security headers
    emit('http-headers', 47, 'Analysing HTTP security headers…');
    ensureActive();
    const headerAnalysis = analyseHeaders(home.headers || {}, { isHttps: effectiveIsHttps });
    const observed = {};
    for (const key of ['content-type', 'server', 'x-powered-by', 'x-generator', 'content-security-policy', 'strict-transport-security', 'x-content-type-options', 'x-frame-options', 'referrer-policy', 'permissions-policy', 'cross-origin-resource-policy', 'cache-control', 'location']) {
      if (home.headers[key] !== undefined) observed[key] = String(home.headers[key]).slice(0, 500);
    }
    state.headers = { observed, security: headerAnalysis.table, notes: [] };
    for (const n of headerAnalysis.observations) state.headers.notes.push(n);
    const beforeHeaders = state.findings.length;
    evaluateHeaderFindings({ analysis: headerAnalysis, isHttps: effectiveIsHttps, finalTarget, addFinding, notes: state.headers.notes });
    const headerCount = state.findings.length - beforeHeaders;
    for (const row of state.headers.security) {
      if (row.name === 'X-Frame-Options' && !row.present && headerAnalysis.csp && /frame-ancestors/i.test(headerAnalysis.csp)) row.note = 'Compensated by CSP frame-ancestors';
    }
    setCheck('http-headers', 'completed', `Analysed ${effectiveIsHttps ? 'HTTPS' : 'HTTP'} response headers: ${headerCount} finding(s) raised across CSP, HSTS${effectiveIsHttps ? '' : ' (not applicable on plain HTTP)'}, nosniff, framing, referrer, permissions and CORP.`);

    // 6) Cookies
    emit('cookies', 58, 'Inspecting publicly observable cookie attributes (values redacted)…');
    ensureActive();
    const cookies = parseSetCookies(home.setCookies || []);
    state.cookies = cookies;
    if (cookies.length === 0) {
      setCheck('cookies', 'completed', 'No Set-Cookie headers were observed on the primary response. JavaScript-set or other-path cookies are not visible to this check.');
    } else {
      const cookieCount = evaluateCookieFindings({ cookies, endpoint: finalTarget.path, addFinding });
      setCheck('cookies', 'completed', `${cookies.length} cookie(s) inspected on the primary response; ${cookieCount} cookie finding(s). Values were redacted and not stored.`);
    }

    // 7) Public exposure checks
    emit('public-exposure', 66, 'Running conservative public-exposure checks (fixed paths, no sensitive downloads)…');
    ensureActive();
    const origin = originFromFinal(finalTarget);
    const sensitiveDefs = [
      { path: '/.env', severity: 'high', title: 'Environment configuration file appears publicly accessible', cwe: 'CWE-538', remediation: 'Remove the file from the web root, block dotfiles at the server/proxy and rotate any credentials it may have contained.' },
      { path: '/.git/HEAD', severity: 'high', title: 'Git metadata appears publicly accessible', cwe: 'CWE-527', remediation: 'Block access to .git directories and deploy built artefacts without repository metadata.' },
      { path: '/backup.zip', severity: 'medium', title: 'Backup archive appears publicly accessible', cwe: 'CWE-530', remediation: 'Remove backup archives from the web root and store backups off-web with strong access controls.' },
      { path: '/db.sql.bak', severity: 'medium', title: 'Database backup file appears publicly accessible', cwe: 'CWE-538', remediation: 'Remove backups from publicly served directories and block backup extensions at the edge.' },
      { path: '/server-status', severity: 'medium', title: 'Server status endpoint appears publicly accessible', cwe: 'CWE-200', remediation: 'Restrict server-status to localhost/administrators or disable the module in production.' },
    ].slice(0, Math.max(1, w.maxExposureProbes || 7));
    for (const def of sensitiveDefs) {
      ensureActive();
      emit('public-exposure', 67, `Probing ${def.path} with HEAD only (body not downloaded)…`);
      const probeUrl = `${origin}${def.path}`;
      try {
        const res = await safeRequest(probeUrl, requestOptions({ method: 'HEAD', readBody: false, followRedirects: false, timeoutMs: Math.min(w.requestTimeoutMs || 10000, 6000) }));
        const contentType = res.headers['content-type'] || '';
        const contentLength = res.headers['content-length'] || null;
        state.exposure.sensitivePaths.push({ path: def.path, status: res.statusCode, contentType: contentType || null, contentLength, bodyDownloaded: false });
        if (res.statusCode >= 200 && res.statusCode < 300) {
          if (/text\/html/i.test(contentType)) {
            state.observations.push(`Probe ${def.path} returned HTTP ${res.statusCode} with HTML content-type; treated as a likely catch-all page, not reported as exposure.`);
            continue;
          }
          addFinding({
            ruleId: `WEB-EXPOSURE-${def.path.replace(/[^a-zA-Z0-9]/g, '')}`, checkId: 'public-exposure', title: def.title, category: 'Public Exposure', severity: def.severity, verification: 'POTENTIAL', confidence: 0.72, cwe: def.cwe, endpoint: def.path,
            evidenceSummary: `HEAD ${probeUrl} returned HTTP ${res.statusCode}${contentType ? ` · Content-Type: ${contentType}` : ''}${contentLength ? ` · Content-Length: ${contentLength}` : ''}. The response body was not downloaded; access is consistent with a publicly reachable file but contents were not inspected.`,
            evidenceRecords: [{ type: 'http-probe', source: `HEAD ${def.path}`, detail: `status=${res.statusCode}; content-type=${contentType || 'none'}; content-length=${contentLength ?? 'unknown'}; bodyDownloaded=false`, url: probeUrl }],
            explanation: `A HEAD request to ${def.path} returned HTTP ${res.statusCode} without an HTML content type. Sensitive files and diagnostic endpoints should not be publicly served. The body was deliberately not downloaded, so this finding is POTENTIAL until the owner confirms the resource is exposed and sensitive.`,
            impact: 'If the resource exists and contains configuration, backups, credentials or source metadata, public access could expose sensitive information to anyone on the internet.',
            remediation: def.remediation,
            references: ['https://owasp.org/www-project-top-ten/', 'https://cwe.mitre.org/data/definitions/538.html'],
          });
        }
      } catch (err) {
        if (err?.code === 'CANCELLED') throw err;
        state.exposure.sensitivePaths.push({ path: def.path, status: 'error', error: err?.message || 'request failed' });
        state.observations.push(`Probe ${def.path} could not complete: ${err?.message || 'request failed'}.`);
      }
    }

    for (const dirPath of ['/admin/', '/uploads/']) {
      ensureActive();
      emit('public-exposure', 70, `Checking ${dirPath} for directory listing…`);
      try {
        const res = await safeRequest(`${origin}${dirPath}`, requestOptions({ method: 'GET', readBody: true, maxBytes: 64 * 1024, followRedirects: false, timeoutMs: Math.min(w.requestTimeoutMs || 10000, 6000) }));
        const titleMatch = String(res.body || '').slice(0, 16_000).match(/<title[^>]*>([^<]{0,140})<\/title>/i);
        const titleText = titleMatch ? titleMatch[1].trim() : '';
        const isListing = res.statusCode === 200 && (/index of\s*\/?/i.test(titleText) || /<h1[^>]*>\s*(?:index of|directory listing for)/i.test(String(res.body || '').slice(0, 8000)));
        state.exposure.directories.push({ path: dirPath, status: res.statusCode, title: titleText || null, listingDetected: isListing });
        if (isListing) {
          addFinding({
            ruleId: 'WEB-EXPOSURE-DIRECTORY-LISTING', checkId: 'public-exposure', dedupeKey: dirPath, title: `Directory listing enabled at ${dirPath}`, category: 'Public Exposure', severity: 'medium', verification: 'CONFIRMED', confidence: 0.93, cwe: 'CWE-548', endpoint: dirPath,
            evidenceSummary: `GET ${dirPath} returned HTTP 200 with index title “${titleText.slice(0, 120)}”.`,
            evidenceRecords: [{ type: 'http-probe', source: `GET ${dirPath}`, detail: `status=200; title="${titleText.slice(0, 140)}"; directory listing pattern detected` }],
            explanation: 'The web server returned an automatically generated directory index at this path. Directory listings expose file names and can reveal backups, configuration files, old versions or administrative resources.',
            impact: 'Attackers can enumerate files and discover sensitive or unlinked resources that were not intended for public view.',
            remediation: 'Disable automatic directory indexes (for example Apache Options -Indexes or Nginx autoindex off), remove unnecessary files from public directories and return 403/404 for directory paths.',
            references: ['https://cwe.mitre.org/data/definitions/548.html'],
          });
        }
      } catch (err) {
        if (err?.code === 'CANCELLED') throw err;
        state.exposure.directories.push({ path: dirPath, status: 'error', error: err?.message || 'request failed' });
      }
    }

    // Public source maps referenced by same-origin scripts
    const scriptSrcs = extractScriptSrcs(home.body);
    const originUrl = new URL(origin);
    const mapCandidates = [];
    for (const src of scriptSrcs) {
      try {
        const abs = new URL(src, home.finalUrl);
        if (abs.origin !== originUrl.origin) continue;
        if (!/\.js$/i.test(abs.pathname)) continue;
        if (abs.pathname.endsWith('.map')) continue;
        const mapUrl = `${abs.origin}${abs.pathname}.map`;
        if (!mapCandidates.includes(mapUrl)) mapCandidates.push(mapUrl);
      } catch {
        /* ignore malformed script URL */
      }
      if (mapCandidates.length >= 3) break;
    }
    for (const mapUrl of mapCandidates) {
      ensureActive();
      emit('public-exposure', 73, 'Checking for publicly served JavaScript source maps…');
      try {
        const res = await safeRequest(mapUrl, requestOptions({ method: 'GET', readBody: true, maxBytes: 128 * 1024, followRedirects: false, timeoutMs: Math.min(w.requestTimeoutMs || 10000, 6000) }));
        let mapJson = null;
        if (res.statusCode === 200) {
          try {
            mapJson = JSON.parse(String(res.body || '').slice(0, 128 * 1024));
          } catch {
            mapJson = null;
          }
        }
        const sources = Array.isArray(mapJson?.sources) ? mapJson.sources.filter((s) => typeof s === 'string') : [];
        const validMap = Boolean(mapJson && (typeof mapJson.mappings === 'string' || sources.length > 0));
        state.exposure.sourceMaps.push({ url: mapUrl, status: res.statusCode, validSourceMap: validMap, sourcesCount: sources.length });
        if (res.statusCode === 200 && validMap) {
          addFinding({
            ruleId: 'WEB-EXPOSURE-SOURCEMAP', checkId: 'public-exposure', dedupeKey: mapUrl, title: 'Public JavaScript source map exposes source structure', category: 'Public Exposure', severity: 'medium', verification: 'CONFIRMED', confidence: 0.9, cwe: 'CWE-540', endpoint: new URL(mapUrl).pathname,
            evidenceSummary: `GET ${new URL(mapUrl).pathname} returned HTTP 200 with a source map referencing ${sources.length} source file(s). Sample: ${sources.slice(0, 3).map((s) => String(s).slice(0, 80)).join(', ') || 'n/a'}.`,
            evidenceRecords: [{ type: 'http-probe', source: `GET ${new URL(mapUrl).pathname}`, detail: `status=200; validSourceMap=true; sources=${sources.length}; sample=${sources.slice(0, 3).map((s) => String(s).slice(0, 80)).join(', ')}` }],
            explanation: 'A source map is publicly downloadable. Source maps can reveal original source code structure, file names, comments and sometimes embedded secrets or internal endpoints, making reconnaissance easier.',
            impact: 'Attackers can read original code logic, discover hidden endpoints or credentials accidentally bundled in source, and identify libraries more precisely.',
            remediation: 'Disable source map generation for production builds or restrict .map files to authenticated internal access; never expose source maps containing secrets or source code you do not intend to publish.',
            references: ['https://cwe.mitre.org/data/definitions/540.html'],
          });
        }
      } catch (err) {
        if (err?.code === 'CANCELLED') throw err;
        state.exposure.sourceMaps.push({ url: mapUrl, status: 'error', error: err?.message || 'request failed' });
      }
    }

    // robots.txt (public by design; informational only)
    try {
      ensureActive();
      const robots = await safeRequest(`${origin}/robots.txt`, requestOptions({ method: 'GET', readBody: true, maxBytes: 8192, followRedirects: false, timeoutMs: Math.min(w.requestTimeoutMs || 10000, 5000) }));
      if (robots.statusCode === 200 && /text\/plain/i.test(robots.headers['content-type'] || '')) {
        const disallow = String(robots.body || '').split(/\r?\n/).map((l) => l.trim()).filter((l) => /^disallow:\s*\S+/i.test(l)).map((l) => l.replace(/^disallow:\s*/i, '')).slice(0, 25);
        state.exposure.robots = { status: 200, disallowCount: disallow.length, disallow };
        const sensitive = disallow.filter((p) => /(?:admin|backup|\.git|\.env|internal|private|config)/i.test(p));
        state.observations.push(`robots.txt is present (${disallow.length} Disallow path(s)). robots.txt is advisory and does not enforce access control.`);
        if (sensitive.length > 0) {
          addFinding({
            ruleId: 'WEB-INFO-ROBOTS-PATHS', checkId: 'public-exposure', title: 'robots.txt lists potentially sensitive paths', category: 'Public Exposure', severity: 'informational', verification: 'INFORMATIONAL', confidence: 0.7, cwe: 'CWE-200', endpoint: '/robots.txt',
            evidenceSummary: `robots.txt Disallow entries include: ${sensitive.slice(0, 5).join(', ')}`,
            evidenceRecords: [{ type: 'public-file', source: 'GET /robots.txt', detail: `Disallow entries of interest: ${sensitive.slice(0, 6).join(', ')}` }],
            explanation: 'robots.txt is publicly readable and only asks well-behaved crawlers not to visit paths. Listing sensitive paths can point attackers toward administrative or backup areas.',
            impact: 'Minor reconnaissance disclosure; paths are not protected merely by appearing in robots.txt.',
            remediation: 'Do not rely on robots.txt for access control; enforce authentication and server-side authorisation on sensitive paths. Consider whether path names in robots.txt need to be advertised.',
            references: ['https://www.rfc-editor.org/rfc/rfc9309'],
          });
        }
      } else {
        state.exposure.robots = { status: robots.statusCode || null, present: false };
      }
    } catch (err) {
      if (err?.code === 'CANCELLED') throw err;
      state.exposure.robots = { status: 'error', error: err?.message || 'request failed' };
    }
    const exposureFindings = state.findings.filter((f) => f.checkId === 'public-exposure').length;
    setCheck('public-exposure', 'completed', `Probed ${sensitiveDefs.length} sensitive path(s) with HEAD only (bodies not downloaded), 2 directory paths, ${mapCandidates.length} source-map candidate(s) and robots.txt; ${exposureFindings} exposure finding(s).`);

    // 8) Technology fingerprinting
    emit('fingerprinting', 80, 'Fingerprinting publicly observable technologies…');
    ensureActive();
    const comments = extractHtmlComments(home.body);
    const fp = fingerprintTechnologies({ headers: home.headers || {}, html: home.body || '', htmlComments: comments });
    state.technologies = fp.technologies;
    const versionDisclosures = evaluateFingerprint({ technologies: fp.technologies, commentEvidence: fp.commentEvidence, endpoint: finalTarget.path, addFinding, observations: state.observations });
    setCheck('fingerprinting', 'completed', `Identified ${fp.technologies.length} technology indicator(s); ${fp.technologies.filter((t) => t.version).length} with explicit version evidence and ${fp.commentEvidence.length} version/build-style HTML comment(s).`);

    // 9) Known vulnerability intelligence
    emit('vulnerability-intel', 87, 'Matching verified version evidence against vulnerability intelligence…');
    ensureActive();
    const vulnResult = await evaluateVulnerabilityIntel({ technologies: fp.technologies, w, fetchImpl, endpoint: finalTarget.path, addFinding, observations: state.observations, limitations: state.limitations, ensureActive });
    setCheck('vulnerability-intel', 'completed', vulnResult.detail);

    // 10) Transparent scoring
    emit('scoring', 95, 'Computing transparent security score from verified findings and coverage…');
    ensureActive();
    const preScoringChecks = WEBSITE_CHECK_DEFS.map((def) => {
      const c = checkMap.get(def.id) || { status: 'not-tested', detail: 'Not reached.' };
      return { id: def.id, label: def.label, status: c.status, detail: c.detail };
    });
    const preCoverage = computeCoverage(preScoringChecks);
    const score = computeWebsiteScore(state.findings, preCoverage, { cancelled: false });
    setCheck('scoring', 'completed', `Score ${score.value}/100 (${score.rating}) from ${state.findings.length} finding(s); coverage ${preCoverage.percent}% (${preCoverage.completed}/${preCoverage.planned} checks completed). Score is an assessment indicator, not proof of security.`);
    emit('scoring', 100, 'Assessment complete.');
    return summariseState(state, 'completed', null);
  } catch (err) {
    const wasCancelled = err?.code === 'CANCELLED' || cancelled();
    const error = wasCancelled
      ? { code: 'CANCELLED', message: 'Assessment cancelled by the user before completion.' }
      : { code: err?.code || 'ASSESSMENT_FAILED', message: err?.message || 'Assessment failed.' };
    for (const def of WEBSITE_CHECK_DEFS) {
      const c = checkMap.get(def.id);
      if (c && c.status === 'not-tested' && c.detail === 'Not reached.') {
        c.status = 'not-tested';
        c.detail = wasCancelled ? 'Not completed — assessment cancelled.' : 'Not completed — assessment stopped after an earlier failure.';
      }
    }
    return summariseState(state, wasCancelled ? 'cancelled' : 'failed', error);
  }
}

