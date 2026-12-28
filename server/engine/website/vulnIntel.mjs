import { matchesRange } from '../util.mjs';

export const WEBSITE_VULN_SNAPSHOT_META = {
  label: 'Bundled website-technology vulnerability snapshot (curated subset — not a live feed)',
  note: 'Matches are potential findings based on publicly observable version evidence. They never confirm exploitability. The snapshot is a small curated subset; verify against NVD, OSV or the vendor advisory.',
  sources: ['https://nvd.nist.gov/', 'https://osv.dev/', 'https://github.com/advisories'],
};

export const WEBSITE_VULNS = [
  {
    id: 'WEB-VULN-JQUERY-XSS',
    packages: ['jquery'],
    range: '<3.5.0',
    cve: 'CVE-2020-11022 / CVE-2020-11023',
    advisory: 'GHSA-gxr4-xjj5-5qvp / GHSA-jpcq-cgw6-v4j6',
    cwe: 'CWE-79',
    cvss: '6.1 (CVSS v3.1)',
    severity: 'medium',
    title: 'jQuery versions before 3.5.0 are affected by XSS in DOM manipulation methods',
    affected: 'jQuery < 3.5.0',
    fixed: '3.5.0 (or current 3.x release)',
    remediation: 'Upgrade jQuery to 3.5.0 or later (prefer the latest 3.x release) and review any code passing untrusted HTML to jQuery methods such as html(), append() or $().',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2020-11022', 'https://nvd.nist.gov/vuln/detail/CVE-2020-11023', 'https://github.com/advisories/GHSA-gxr4-xjj5-5qvp'],
  },
  {
    id: 'WEB-VULN-BOOTSTRAP-XSS',
    packages: ['bootstrap'],
    range: '<3.4.1',
    cve: 'CVE-2019-8331',
    advisory: 'GHSA-9mvj-f7w8-pvh2',
    cwe: 'CWE-79',
    cvss: '6.1 (CVSS v3.1)',
    severity: 'medium',
    title: 'Bootstrap versions before 3.4.1 are affected by XSS in tooltip and popover',
    affected: 'Bootstrap < 3.4.1',
    fixed: '3.4.1 (or current 4.x / 5.x release)',
    remediation: 'Upgrade Bootstrap to 3.4.1 or later (prefer a supported major version) and avoid passing untrusted content to tooltip/popover data attributes.',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2019-8331', 'https://github.com/advisories/GHSA-9mvj-f7w8-pvh2'],
  },
];

export function matchVulnerabilities(technologies = []) {
  const matches = [];
  for (const tech of technologies) {
    if (!tech || !tech.version) continue;
    const name = String(tech.name || '').toLowerCase();
    for (const vuln of WEBSITE_VULNS) {
      if (!vuln.packages.some((pkg) => name === pkg || name.includes(pkg))) continue;
      if (!matchesRange(tech.version, vuln.range)) continue;
      matches.push({
        vuln,
        technology: tech,
        findingId: null,
      });
    }
  }
  return matches;
}

function normaliseSeverity(raw) {
  const s = String(raw || '').toLowerCase();
  if (s.includes('critical')) return 'critical';
  if (s.includes('high')) return 'high';
  if (s.includes('moderate') || s.includes('medium')) return 'medium';
  if (s.includes('low')) return 'low';
  return 'medium';
}

/**
 * Optional live lookup against the public OSV API for recognised npm packages.
 * Returns { vulns, error? }. Never throws.
 */
export async function queryOsv({ packageName, version, fetchImpl = globalThis.fetch, timeoutMs = 5000, url = 'https://api.osv.dev/v1/query' }) {
  if (typeof fetchImpl !== 'function') return { vulns: [], error: 'fetch is unavailable' };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ package: { ecosystem: 'npm', name: packageName }, version }),
      signal: controller.signal,
    });
    if (!res.ok) return { vulns: [], error: `OSV returned HTTP ${res.status}` };
    const data = await res.json();
    const vulns = Array.isArray(data?.vulns) ? data.vulns.slice(0, 12) : [];
    return {
      vulns: vulns.map((v) => ({
        id: v.id || 'OSV-UNKNOWN',
        aliases: (v.aliases || []).filter(Boolean).slice(0, 6),
        summary: String(v.summary || v.details || 'No summary provided by OSV.').slice(0, 300),
        severity: normaliseSeverity(v.database_specific?.severity || v.severity?.[0]?.type || ''),
        references: (v.references || []).map((r) => r.url).filter(Boolean).slice(0, 3),
        published: v.published || null,
      })),
    };
  } catch (err) {
    return { vulns: [], error: err?.name === 'AbortError' ? 'OSV lookup timed out' : `OSV lookup failed: ${err?.message || 'network error'}` };
  } finally {
    clearTimeout(timer);
  }
}

export function osvMatchesToFindings(osvResults) {
  const findings = [];
  for (const { tech, osv } of osvResults || []) {
    for (const v of osv.vulns || []) {
      findings.push({
        ruleId: `OSV-${v.id}`,
        title: `Potential vulnerability in ${tech.name} ${tech.version}: ${v.id}`,
        category: 'Known Vulnerability Intelligence',
        severity: v.severity || 'medium',
        verification: 'POTENTIAL',
        confidence: 0.68,
        cve: v.aliases.filter((a) => /^CVE-/i.test(a)).join(', ') || undefined,
        cwe: undefined,
        cvss: undefined,
        endpoint: tech.sourceEndpoint || '/',
        evidenceSummary: `${tech.name} ${tech.version} matched OSV advisory ${v.id}${v.aliases.length ? ` (${v.aliases.join(', ')})` : ''}: ${v.summary}`,
        evidenceRecords: [{ type: 'vulnerability-intelligence', source: 'OSV (live lookup)', value: `${v.id} · ${v.summary}`, url: `https://osv.dev/vulnerability/${v.id}` }],
        explanation: `Version evidence for ${tech.name} ${tech.version} was observed publicly and matched OSV advisory ${v.id}. Version evidence alone does not confirm exploitability on this deployment.`,
        impact: 'If the affected component is actually used in the way described by the advisory, an attacker could potentially exploit it. Verify the advisory and the deployed version before acting.',
        remediation: `Review ${v.id} on OSV and the linked vendor advisory. Upgrade ${tech.name} to a fixed version if affected, or apply compensating controls.`,
        references: [...new Set([`https://osv.dev/vulnerability/${v.id}`, ...v.references])].slice(0, 4),
        intelligenceSource: 'OSV live lookup (api.osv.dev)',
      });
    }
  }
  return findings;
}
