import crypto from 'node:crypto';

export function uid(prefix = 'id') {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

export function nowIso() {
  return new Date().toISOString();
}

export function clamp(n, min, max) {
  return Math.max(min, Math.min(max, n));
}

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

export function severityRank(sev) {
  const idx = SEVERITY_ORDER.indexOf(String(sev || '').toLowerCase());
  return idx === -1 ? 99 : idx;
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
}

export function truncate(str, max = 240) {
  const s = String(str ?? '');
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

export function parseJsonSafe(str, fallback = null) {
  try {
    return JSON.parse(str);
  } catch {
    return fallback;
  }
}

export function sha256(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function hostOf(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

export function isLoopbackHost(hostname) {
  if (!hostname) return false;
  const h = hostname.toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]';
}

export function isPrivateIp(ip) {
  const parts = String(ip).split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p))) return false;
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

export function isReservedDocIp(ip) {
  const parts = String(ip).split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p))) return false;
  const [a, b, c] = parts;
  // RFC 5737 documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  return false;
}

export function normalizeSeverity(s) {
  const v = String(s || '').toLowerCase();
  return SEVERITY_ORDER.includes(v) ? v : 'low';
}

export function compareVersions(a, b) {
  const pa = String(a).split(/[^0-9A-Za-z]+/).filter(Boolean);
  const pb = String(b).split(/[^0-9A-Za-z]+/).filter(Boolean);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const x = pa[i] ?? '0';
    const y = pb[i] ?? '0';
    const nx = Number(x);
    const ny = Number(y);
    if (!Number.isNaN(nx) && !Number.isNaN(ny)) {
      if (nx !== ny) return nx < ny ? -1 : 1;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

export function matchesRange(version, range) {
  // Supports simple ranges such as "<4.17.21", "<=8.5.1", ">=1.0.0 <2.0.0".
  if (!version) return false;
  const clauses = String(range).trim().split(/\s+/);
  for (const clause of clauses) {
    const m = clause.match(/^(<=|>=|<|>|=)?\s*v?([0-9][0-9A-Za-z.\-]*)$/);
    if (!m) continue;
    const op = m[1] || '=';
    const target = m[2];
    const cmp = compareVersions(version, target);
    if (op === '<' && !(cmp < 0)) return false;
    if (op === '<=' && !(cmp <= 0)) return false;
    if (op === '>' && !(cmp > 0)) return false;
    if (op === '>=' && !(cmp >= 0)) return false;
    if (op === '=' && cmp !== 0) return false;
  }
  return true;
}
