import dns from 'node:dns/promises';
import { isPrivateIp, isReservedDocIp, clamp } from './util.mjs';
import { THREAT_DATASET_META, THREAT_INDICATORS, THREAT_RELATIONSHIPS } from '../data/threatDataset.mjs';

export const THREAT_ENGINE_INFO = {
  name: 'NEXA threat indicator analyser',
  kind: 'Local parsing, validation, sample dataset matching and optional DNS enrichment',
  description:
    'Extracts and validates indicators of compromise from pasted or defanged text, matches them against a bundled synthetic demonstration dataset, scores confidence with transparent factors, builds a relationship graph and temporarily resolves public domains/IPs when live lookup is explicitly enabled.',
  limitations: [
    'No commercial threat-intelligence feed, passive DNS, WHOIS/RDAP, geolocation or malware sandbox is connected.',
    'The bundled dataset is synthetic training data using reserved example ranges; it is not real threat intelligence.',
    'Live enrichment performs DNS resolution only — no HTTP requests or port scanning are performed.',
    'Confidence scores express how well an indicator is supported by local evidence, not the probability that an indicator is malicious.',
  ],
};

const DOMAIN_TLD = '(?:com|net|org|io|info|biz|example|internal|local|test|invalid|xyz|ru|cn|co|uk|de|app|dev|cloud|online|site|top|me|us|shop|club|live|pro)';
const DOMAIN_RE = new RegExp(`\\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+${DOMAIN_TLD}\\b`, 'gi');
const URL_RE = /https?:\/\/[^\s'"<>()]+/gi;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const HASH_RE = /\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;

export function refang(input) {
  return String(input)
    .replace(/hxxps:\/\//gi, 'https://')
    .replace(/hxxp:\/\//gi, 'http://')
    .replace(/hxxp:\/\//gi, 'http://')
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]/gi, '.')
    .replace(/\[:\]|\(:\)/g, ':')
    .replace(/\[@\]|\[at\]|\(at\)/gi, '@')
    .replace(/\[/g, '[');
}

export function defang(value) {
  return String(value).replace(/^https/i, 'hxxps').replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
}

function cleanToken(t) {
  return t.replace(/[.,;:]+$/, '');
}

function classifyIndicator(type, value) {
  if (type === 'ipv4') {
    if (isReservedDocIp(value)) return { classification: 'Documentation range (RFC 5737) — non-routable, synthetic', synthetic: true, reserved: true, valid: true };
    if (isPrivateIp(value)) return { classification: 'Private / reserved IP range — not internet-routable', synthetic: false, reserved: true, valid: true };
    if (/^(?:0|127)\./.test(value)) return { classification: 'Loopback / special-use range', synthetic: false, reserved: true, valid: true };
    return { classification: 'Public IPv4 address', synthetic: false, reserved: false, valid: true };
  }
  if (type === 'domain') {
    const lower = value.toLowerCase();
    if (/\.(?:example|test|invalid)$/.test(lower) || /\.example\./.test(lower)) return { classification: 'Reserved .example / .test domain (RFC 2606) — synthetic', synthetic: true, reserved: true, valid: true };
    if (/\.(?:internal|local)$/.test(lower)) return { classification: 'Private-use / internal domain suffix', synthetic: false, reserved: true, valid: true };
    if (/^\d+\.\d+\.\d+\.\d+$/.test(lower)) return { classification: 'Domain literal that looks like an IP address', synthetic: false, reserved: false, valid: false };
    return { classification: 'Public domain name', synthetic: false, reserved: false, valid: true };
  }
  if (type === 'url') {
    let u;
    try {
      u = new URL(value);
    } catch {
      return { classification: 'Malformed URL', synthetic: false, reserved: false, valid: false };
    }
    const host = u.hostname;
    const hostIsDoc = isReservedDocIp(host) || /\.(?:example|test|invalid)$/i.test(host);
    const scheme = u.protocol === 'https:' ? 'HTTPS' : 'Cleartext HTTP';
    return {
      classification: `${scheme} URL${hostIsDoc ? ' on a reserved / synthetic host' : ''}${u.protocol === 'http:' ? ' — unencrypted transport' : ''}`,
      synthetic: hostIsDoc,
      reserved: hostIsDoc || isPrivateIp(host),
      valid: true,
      host,
    };
  }
  if (type === 'sha256') return { classification: 'SHA-256 file hash (64 hex characters)', synthetic: null, reserved: false, valid: true };
  if (type === 'sha1') return { classification: 'SHA-1 file hash (40 hex characters)', synthetic: null, reserved: false, valid: true };
  if (type === 'md5') return { classification: 'MD5 file hash (32 hex characters)', synthetic: null, reserved: false, valid: true };
  if (type === 'email') return { classification: 'Email address', synthetic: false, reserved: false, valid: true };
  if (type === 'cve') return { classification: 'Public vulnerability identifier (reference only — not an IOC)', synthetic: null, reserved: false, valid: true };
  return { classification: 'Unclassified indicator', synthetic: null, reserved: false, valid: true };
}

export function extractIndicators(rawInput) {
  const text = refang(rawInput);
  const found = new Map();
  const add = (type, rawValue) => {
    const value = type === 'hash' ? rawValue.toLowerCase() : rawValue.replace(/[),.;]+$/, '');
    if (!value) return;
    const key = `${type}:${value.toLowerCase()}`;
    if (found.has(key)) return;
    found.set(key, { type, value });
  };

  for (const m of text.match(URL_RE) || []) {
    add('url', cleanToken(m));
  }
  for (const m of text.match(DOMAIN_RE) || []) {
    // Avoid matching individual file names ending in TLD-like strings inside URLs (e.g. payload.sh is not in TLD list).
    add('domain', m.toLowerCase());
  }
  for (const m of text.match(IPV4_RE) || []) {
    add('ipv4', m);
  }
  for (const m of text.match(HASH_RE) || []) {
    const len = m.length;
    add(len === 64 ? 'sha256' : len === 40 ? 'sha1' : 'md5', m.toLowerCase());
  }
  for (const m of text.match(EMAIL_RE) || []) add('email', m.toLowerCase());
  for (const m of text.match(CVE_RE) || []) add('cve', m.toUpperCase());

  const order = { url: 0, domain: 1, ipv4: 2, email: 3, sha256: 4, sha1: 5, md5: 6, cve: 7 };
  return [...found.values()].sort((a, b) => (order[a.type] ?? 9) - (order[b.type] ?? 9) || a.value.localeCompare(b.value));
}

async function withTimeout(promise, ms) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('timeout')), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function liveEnrich(indicator, verdict) {
  if (!verdict.valid) return { source: 'live-dns', requested: true, attempted: false, status: 'skipped', detail: 'Invalid indicator syntax.' };
  if (indicator.type === 'domain') {
    if (verdict.synthetic || verdict.reserved) {
      return { source: 'live-dns', requested: true, attempted: false, status: 'skipped', detail: 'Reserved / synthetic domain (.example, .test, .invalid or internal suffix) — not sent to public DNS.' };
    }
    try {
      const a = await withTimeout(dns.resolve4(indicator.value), 3500).catch(() => []);
      const aaaa = await withTimeout(dns.resolve6(indicator.value), 3500).catch(() => []);
      const addresses = [...a, ...aaaa];
      return {
        source: 'live-dns',
        requested: true,
        attempted: true,
        status: addresses.length ? 'resolved' : 'no-records',
        detail: addresses.length ? `A/AAAA records: ${addresses.join(', ')}` : 'No A or AAAA records returned (or lookup failed).',
        addresses,
        queriedAt: new Date().toISOString(),
      };
    } catch (err) {
      return { source: 'live-dns', requested: true, attempted: true, status: 'error', detail: `DNS lookup failed: ${err.message}` };
    }
  }
  if (indicator.type === 'ipv4') {
    if (!verdict.reserved) {
      try {
        const names = await withTimeout(dns.reverse(indicator.value), 3500);
        return { source: 'live-dns', requested: true, attempted: true, status: names.length ? 'resolved' : 'no-records', detail: names.length ? `PTR: ${names.join(', ')}` : 'No PTR record returned.', addresses: names, queriedAt: new Date().toISOString() };
      } catch (err) {
        return { source: 'live-dns', requested: true, attempted: true, status: 'no-records', detail: `Reverse lookup returned no PTR record (${err.code || err.message}).` };
      }
    }
    return { source: 'live-dns', requested: true, attempted: false, status: 'skipped', detail: 'Reserved / private IP address — reverse lookup not attempted.' };
  }
  return { source: 'live-dns', requested: true, attempted: false, status: 'skipped', detail: `Live DNS enrichment is only defined for domains and IPv4 addresses (not ${indicator.type}).` };
}

function scoreIndicator(indicator, verdict, match, liveResult) {
  const factors = [];
  let score = 0;
  factors.push({ label: 'Parsed and normalised from submitted text', delta: 0.2 });
  score += 0.2;
  if (verdict.valid) {
    factors.push({ label: 'Format validation passed', delta: 0.15 });
    score += 0.15;
  } else {
    factors.push({ label: 'Format validation failed', delta: -0.15 });
    score -= 0.15;
  }
  if (match) {
    const delta = Math.round(0.4 * match.confidence * 100) / 100;
    factors.push({ label: `Matched bundled synthetic dataset (${match.label})`, delta });
    score += delta;
  } else {
    factors.push({ label: 'No match in bundled dataset', delta: 0 });
  }
  if (verdict.synthetic) {
    factors.push({ label: 'Reserved / synthetic range — low operational relevance', delta: -0.1 });
    score -= 0.1;
  }
  if (factorLive(liveResult)) {
    factors.push({ label: `Live DNS: ${liveResult.status}`, delta: liveResult.status === 'resolved' ? 0.1 : 0.02 });
    score += liveResult.status === 'resolved' ? 0.1 : 0.02;
  }
  const confidence = Math.round(clamp(score, 0.05, 0.95) * 100) / 100;
  return { confidence, factors };
}

function factorLive(liveResult) {
  return liveResult && liveResult.requested && liveResult.attempted && ['resolved', 'no-records'].includes(liveResult.status);
}

function buildReport(result) {
  const lines = [];
  lines.push(`# Threat Intelligence Report — ${result.generatedAt.slice(0, 10)}`);
  lines.push('');
  lines.push(`**Analyses:** ${result.indicators.length} indicator(s) parsed from submitted text.`);
  lines.push(`**Scope:** ${THREAT_ENGINE_INFO.kind}. Live DNS enrichment was ${result.liveEnrichmentRequested ? 'requested' : 'not requested'}.`);
  lines.push('');
  lines.push('## Intelligence sources');
  lines.push('- Local input parsing and format validation — implemented.');
  lines.push(`- ${THREAT_DATASET_META.name} (${THREAT_DATASET_META.type}) — synthetic training data, not a live feed.`);
  lines.push(`- Live DNS resolution — ${result.liveEnrichmentRequested ? 'requested for eligible public indicators' : 'disabled for this run'}. No commercial reputation feed, passive DNS or malware sandbox is connected.`);
  lines.push('');
  lines.push('## Indicators');
  if (result.indicators.length === 0) {
    lines.push('No indicators were extracted from the submitted text.');
  } else {
    lines.push('| Indicator (defanged) | Type | Classification | Confidence | Dataset match |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const i of result.indicators) {
      lines.push(`| \`${defang(i.value)}\` | ${i.type} | ${i.classification} | ${Math.round(i.confidence * 100)}% | ${i.datasetMatch ? i.datasetMatch.label : 'None'} |`);
    }
  }
  lines.push('');
  lines.push('## Confidence & scoring transparency');
  lines.push('Confidence expresses support from the evidence available in this prototype (syntax checks, local dataset and optional DNS), not the probability that an indicator is malicious.');
  for (const i of result.indicators) {
    lines.push(`- \`${defang(i.value)}\`: ${i.confidenceFactors.map((f) => `${f.label} (${f.delta >= 0 ? '+' : ''}${Math.round(f.delta * 100)}%)`).join('; ')}`);
  }
  lines.push('');
  lines.push('## Relationships');
  if (result.relationships.edges.length === 0) lines.push('No relationships were derived. Submit multiple related indicators (for example a URL and its host) to see graph links.');
  else for (const e of result.relationships.edges) lines.push(`- \`${defang(e.from)}\` → \`${defang(e.to)}\` — ${e.label} (confidence ${Math.round(e.confidence * 100)}%)`);
  lines.push('');
  lines.push('## Campaign / dataset matches');
  if (result.campaignMatches.length === 0) lines.push(`No indicators matched ${THREAT_DATASET_META.name}. Unmatched indicators remain unclassified — this does not mean they are benign.`);
  else for (const m of result.campaignMatches) lines.push(`- ${THREAT_DATASET_META.name} · ${m.role} · ${m.label} — matched \`${defang(m.indicator)}\` (synthetic confidence ${Math.round(m.confidence * 100)}%)`);
  lines.push('');
  lines.push('## Live enrichment results');
  const live = result.indicators.filter((i) => i.live);
  if (live.length === 0) lines.push('No live lookups were performed for this run.');
  else for (const i of live) lines.push(`- \`${defang(i.value)}\`: ${i.live.status} — ${i.live.detail}`);
  lines.push('');
  lines.push('## Analytical notes & limitations');
  for (const lim of THREAT_ENGINE_INFO.limitations) lines.push(`- ${lim}`);
  if (THREAT_DATASET_META.synthetic) lines.push(`- ${THREAT_DATASET_META.disclaimer}`);
  lines.push('');
  lines.push('## Recommended next steps');
  lines.push('- Validate indicators against authoritative, licensed feeds before operational blocking or takedown decisions.');
  lines.push('- For matched synthetic indicators, use them only in lab exercises; do not block documentation ranges.');
  lines.push('- For public indicators, correlate DNS/host data with internal logs and preserve original context for human review.');
  lines.push('');
  return lines.join('\n');
}

export async function analyzeThreatIntel({ text = '', live = false }) {
  const started = Date.now();
  const input = String(text || '').slice(0, 20000);
  const refanged = refang(input);
  const extracted = extractIndicators(input);
  const liveRequested = live === true;

  const indicators = [];
  for (const ind of extracted) {
    const verdict = classifyIndicator(ind.type, ind.value);
    const match = THREAT_INDICATORS.find((d) => d.indicator.toLowerCase() === ind.value.toLowerCase() && d.type === ind.type) || null;
    const liveResult = liveRequested ? await liveEnrich(ind, verdict) : { source: 'live-dns', requested: false, attempted: false, status: 'disabled', detail: 'Not requested for this run.' };
    const { confidence, factors } = scoreIndicator(ind, verdict, match, liveResult);
    const sources = [{ name: 'NEXA local parser & validator', type: 'local' }];
    if (match) sources.push({ name: `${THREAT_DATASET_META.name} (bundled synthetic dataset)`, type: 'local-dataset', synthetic: true });
    if (liveRequested) sources.push({ name: 'Live DNS lookup (system resolver)', type: 'live-dns', status: liveResult.status });
    indicators.push({
      id: `${ind.type}:${ind.value.toLowerCase()}`,
      type: ind.type,
      value: ind.value,
      defanged: defang(ind.value),
      classification: verdict.classification,
      synthetic: verdict.synthetic,
      reserved: verdict.reserved,
      valid: verdict.valid,
      confidence,
      confidenceFactors: factors,
      datasetMatch: match
        ? { campaign: THREAT_DATASET_META.id, name: THREAT_DATASET_META.name, role: match.role, label: match.label, category: match.category, context: match.context, datasetConfidence: match.confidence }
        : null,
      assessment: match ? `Matched synthetic dataset: ${match.label}. Synthetic training indicator — not real threat intelligence.` : verdict.synthetic ? 'Synthetic / reserved range. No dataset match.' : 'Not found in the bundled dataset. Unclassified — not evidence of benignness.',
      live: liveRequested ? liveResult : null,
      sources,
    });
  }

  // Relationships
  const values = new Set(indicators.map((i) => i.value.toLowerCase()));
  const edgeKeys = new Set();
  const edges = [];
  const addEdge = (from, to, relation, label, confidence, origin) => {
    if (!values.has(from.toLowerCase()) || !values.has(to.toLowerCase()) || from.toLowerCase() === to.toLowerCase()) return;
    const key = `${from.toLowerCase()}|${to.toLowerCase()}|${relation}`;
    if (edgeKeys.has(key)) return;
    edgeKeys.add(key);
    edges.push({ from, to, relation, label, confidence, origin });
  };
  for (const rel of THREAT_RELATIONSHIPS) addEdge(rel.from, rel.to, rel.relation, rel.label, rel.confidence, 'bundled-dataset');
  // structural
  for (const ind of indicators) {
    if (ind.type === 'url') {
      try {
        const host = new URL(ind.value).hostname.toLowerCase();
        const hostNode = indicators.find((x) => x.type === 'domain' && x.value.toLowerCase() === host);
        if (hostNode) addEdge(ind.value, hostNode.value, 'contains-host', 'URL host extracted from the submitted URL', 0.95, 'structural');
      } catch {
        /* ignore */
      }
    }
    if (ind.type === 'email') {
      const domain = ind.value.split('@')[1];
      if (domain && values.has(domain)) addEdge(ind.value, domain, 'email-domain', 'Email domain extracted from the submitted address', 0.95, 'structural');
    }
  }
  // co-observation if no edges
  if (edges.length === 0 && indicators.length > 1) {
    const first = indicators[0];
    for (const other of indicators.slice(1)) {
      addEdge(first.value, other.value, 'co-observed', 'Submitted together — co-observation only, not an established relationship', 0.3, 'submission-context');
    }
  }
  const nodes = indicators.map((i) => ({ id: i.value, type: i.type, confidence: i.confidence, datasetMatch: Boolean(i.datasetMatch), synthetic: i.synthetic }));
  const relationships = { nodes, edges, note: 'Edges from the bundled dataset are synthetic training associations. Co-observation edges only indicate the indicators were submitted together.' };

  const campaignMatches = indicators.filter((i) => i.datasetMatch).map((i) => ({
    indicator: i.value,
    type: i.type,
    campaign: THREAT_DATASET_META.id,
    campaignName: THREAT_DATASET_META.name,
    role: i.datasetMatch.role,
    label: i.datasetMatch.label,
    category: i.datasetMatch.category,
    context: i.datasetMatch.context,
    confidence: i.datasetMatch.datasetConfidence,
    synthetic: true,
  }));

  const byType = {};
  for (const i of indicators) byType[i.type] = (byType[i.type] || 0) + 1;
  const generatedAt = new Date().toISOString();
  const result = {
    analysisId: `ti_${Date.now().toString(36)}`,
    generatedAt,
    liveEnrichmentRequested: liveRequested,
    input: { length: input.length, defangedInput: refanged !== input },
    indicators,
    relationships,
    campaignMatches,
    dataset: THREAT_DATASET_META,
    summary: {
      totalIndicators: indicators.length,
      byType,
      datasetMatches: campaignMatches.length,
      uniqueCampaigns: new Set(campaignMatches.map((c) => c.campaign)).size,
      syntheticOrReserved: indicators.filter((i) => i.synthetic || i.reserved).length,
      liveLookupsAttempted: indicators.filter((i) => i.live?.attempted).length,
      averageConfidence: indicators.length ? Math.round((indicators.reduce((s, i) => s + i.confidence, 0) / indicators.length) * 100) / 100 : 0,
      sourcesSummary: ['Local parser & validator', 'Bundled synthetic dataset', ...(liveRequested ? ['Live DNS (optional)'] : [])],
      note: 'Average confidence reflects local evidence support, not probability of malice.',
    },
    engine: THREAT_ENGINE_INFO,
    reasoningMode: 'deterministic-parser-local-enrichment',
    elapsedMs: Date.now() - started,
  };
  result.report = { title: `Threat Intelligence Report — ${generatedAt.slice(0, 10)}`, markdown: buildReport(result) };
  return result;
}
