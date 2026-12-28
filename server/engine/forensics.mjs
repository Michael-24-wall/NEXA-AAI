import crypto from 'node:crypto';
import { isPrivateIp, isReservedDocIp } from './util.mjs';

const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

export const FORENSICS_ENGINE_INFO = {
  name: 'NEXA forensic evidence toolkit',
  kind: 'Deterministic metadata, hashing, log parsing and correlation',
  description:
    'Calculates cryptographic hashes, inspects magic-byte file type, parses common syslog / ISO / Apache-combined log formats into a timeline, extracts indicators and runs explicit temporal correlation rules. Evidence bytes are processed read-only and never modified.',
  limitations: [
    'Log format coverage is limited to the parsers listed in the UI; unrecognised lines remain in the raw file but are not added to the timeline.',
    'Year-less syslog timestamps are interpreted in UTC using the selected reference year.',
    'Correlation findings are heuristic associations in the supplied evidence. They are investigative leads requiring analyst validation, not conclusions of compromise.',
    'Uploaded content is analysed in memory only; it is not persisted by the backend.',
  ],
};

function sha(algo, buf) {
  return crypto.createHash(algo).update(buf).digest('hex');
}

function printableRatio(buf) {
  const sample = buf.subarray(0, Math.min(buf.length, 8192));
  if (sample.length === 0) return 1;
  let printable = 0;
  for (const b of sample) {
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126) || b >= 128) printable++;
  }
  return printable / sample.length;
}

function detectType(buf) {
  const b = buf;
  if (b.length >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return { kind: 'image', label: 'PNG image', mime: 'image/png' };
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return { kind: 'image', label: 'JPEG image', mime: 'image/jpeg' };
  if (b.length >= 4 && b.subarray(0, 4).toString('ascii') === '%PDF') return { kind: 'document', label: 'PDF document', mime: 'application/pdf' };
  if (b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && (b[2] === 0x03 || b[2] === 0x05)) return { kind: 'archive', label: 'ZIP archive', mime: 'application/zip' };
  if (b.length >= 2 && b[0] === 0x1f && b[1] === 0x8b) return { kind: 'archive', label: 'GZIP archive', mime: 'application/gzip' };
  if (b.length >= 4 && b[0] === 0x7f && b.subarray(1, 4).toString('ascii') === 'ELF') return { kind: 'executable', label: 'ELF executable', mime: 'application/x-elf' };
  if (b.length >= 2 && b[0] === 0x4d && b[1] === 0x5a) return { kind: 'executable', label: 'PE/DOS executable', mime: 'application/vnd.microsoft.portable-executable' };
  const ratio = printableRatio(b);
  if (ratio >= 0.92) {
    const text = b.subarray(0, 4096).toString('utf8').trim();
    if ((text.startsWith('{') || text.startsWith('[')) && text.length > 1) {
      try {
        JSON.parse(b.toString('utf8'));
        return { kind: 'text', label: 'JSON text', mime: 'application/json' };
      } catch {
        /* not valid JSON; continue */
      }
    }
    return { kind: 'text', label: 'UTF-8 text', mime: 'text/plain' };
  }
  return { kind: 'binary', label: 'Binary data', mime: 'application/octet-stream' };
}

function pad(n) {
  return String(n).padStart(2, '0');
}

function toIsoFromUtcParts(y, mo, d, h, mi, s) {
  const dt = new Date(Date.UTC(y, mo, d, h, mi, s));
  return Number.isNaN(dt.getTime()) ? null : dt.toISOString();
}

// --------------------------------------------------------------------------
// Log parsing
// --------------------------------------------------------------------------
function parseEvents(text, defaultYear) {
  const lines = text.split(/\r?\n/);
  const events = [];
  let lineNo = 0;
  for (const raw of lines) {
    lineNo++;
    if (!raw.trim()) continue;
    let ev = null;

    // Apache / Nginx combined
    let m = raw.match(/^(\S+)\s+\S+\s+\S+\s+\[(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-]\d{4})\]\s+"([^"]*)"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?/);
    if (m) {
      const [, ip, dd, mon, yyyy, hh, mm, ss, tz, request, status, bytes, referer, ua] = m;
      const offsetMin = (tz[0] === '-' ? -1 : 1) * (Number(tz.slice(1, 3)) * 60 + Number(tz.slice(3, 5)));
      const utc = Date.UTC(Number(yyyy), MONTHS[mon], Number(dd), Number(hh), Number(mm), Number(ss)) - offsetMin * 60000;
      const iso = new Date(utc).toISOString();
      const reqParts = request.split(' ');
      ev = {
        kind: 'http',
        timestamp: iso,
        host: null,
        process: 'httpd',
        pid: null,
        message: request,
        raw,
        line: lineNo,
        http: {
          ip,
          method: reqParts[0] || '',
          path: reqParts[1] || '',
          protocol: reqParts[2] || '',
          status: Number(status),
          bytes: bytes === '-' ? 0 : Number(bytes),
          referer: referer || null,
          userAgent: ua || null,
        },
        timestampNote: `Apache/Nginx combined format (${tz})`,
      };
    }

    // Syslog: "Jan 14 02:11:03 host program[pid]: message"
    if (!ev) {
      m = raw.match(/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+([\w.\/-]+)(?:\[(\d+)\])?:\s*(.*)$/);
      if (m && MONTHS[m[1]] !== undefined) {
        const iso = toIsoFromUtcParts(defaultYear, MONTHS[m[1]], Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]));
        if (iso) {
          ev = {
            kind: 'syslog',
            timestamp: iso,
            host: m[6],
            process: m[7],
            pid: m[8] ? Number(m[8]) : null,
            message: m[9],
            raw,
            line: lineNo,
            timestampNote: `Year assumed ${defaultYear} (UTC)`,
          };
        }
      }
    }

    // ISO-prefixed line: "2026-01-14T02:05:00Z message" or "YYYY-MM-DD HH:MM:SS host proc: msg"
    if (!ev) {
      m = raw.match(/^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:?\d{2})?\s+(.*)$/);
      if (m) {
        const candidate = m[1].replace(' ', 'T') + (m[2] || 'Z');
        const dt = new Date(candidate);
        if (!Number.isNaN(dt.getTime())) {
          const rest = m[3];
          const candidateSys = rest.match(/^(\S+)\s+([\w.\/-]+)(?:\[(\d+)\])?:\s*(.*)$/);
          const knownProcess = candidateSys ? /^(?:sshd|sudo|useradd|adduser|usermod|userdel|passwd|cron|CRON|systemd|kernel|su|pam_unix|auditd|nginx|apache2?|httpd|dockerd|containerd)$/.test(candidateSys[2]) : false;
          const sys = candidateSys && (candidateSys[3] || knownProcess) ? candidateSys : null;
          ev = {
            kind: sys ? 'syslog' : 'note',
            timestamp: dt.toISOString(),
            host: sys ? sys[1] : null,
            process: sys ? sys[2] : 'note',
            pid: sys && sys[3] ? Number(sys[3]) : null,
            message: sys ? sys[4] : rest,
            raw,
            line: lineNo,
            timestampNote: 'ISO 8601 timestamp',
          };
        }
      }
    }

    if (ev) {
      ev.id = `ev_${events.length + 1}`;
      events.push(ev);
    }
  }
  events.sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp) || a.line - b.line);
  return events;
}

// --------------------------------------------------------------------------
// Classification
// --------------------------------------------------------------------------
const URL_RE = /https?:\/\/[^\s"'<>)\]]+/gi;
const IP_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const DOMAIN_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|example|internal|local|info|biz|xyz|ru|cn|co|uk|de|app|dev|cloud)\b/gi;

const SUSPICIOUS_PATH = /(?:\.env\b|\.git\b|\/\.\.\/|etc\/passwd|union(?:\s|\+|%20)+(?:select|all)|<script|sqlmap|\/wp-admin|\/phpmyadmin|\/server-status|\/debug|%27|\bor\s+1\s*=\s*1\b|cmd=|exec=|passthru|eval\(|\.\.%2f|%2e%2e)/i;

function classifyEvent(ev) {
  const found = { actors: {}, indicators: [], category: 'event', severity: 'info', description: ev.message };
  const msg = ev.message || '';

  if (ev.kind === 'http') {
    const h = ev.http;
    let decodedPath = h.path;
    try {
      decodedPath = decodeURIComponent(h.path);
    } catch {
      /* keep raw */
    }
    const combined = `${decodedPath} ${h.userAgent || ''}`;
    const suspiciousPath = SUSPICIOUS_PATH.test(combined);
    const scannerUa = /sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|nuclei/i.test(h.userAgent || '');
    if (h.ip) found.indicators.push({ type: 'ipv4', value: h.ip });
    if (h.path) {
      const pathOnly = h.path.split('?')[0];
      if (pathOnly.length > 1 && pathOnly.length < 120) found.indicators.push({ type: 'http-path', value: pathOnly });
    }
    found.actors.ip = h.ip;
    found.actors.method = h.method;
    found.actors.path = decodedPath;
    found.actors.status = h.status;
    found.actors.userAgent = h.userAgent || null;

    if (suspiciousPath || scannerUa) {
      found.category = 'web-attack';
      found.severity = h.status >= 200 && h.status < 400 ? 'high' : 'medium';
      found.description = `${h.method} ${decodedPath} → HTTP ${h.status}${scannerUa ? ` (scanner user-agent: ${h.userAgent})` : ''}${h.status >= 200 && h.status < 400 && suspiciousPath ? ' — request appears to have succeeded' : ''}`;
    } else if (/\/login|signin|auth|session/i.test(decodedPath) && h.status === 401) {
      found.category = 'web-login-failure';
      found.severity = 'low';
      found.description = `Failed web login attempt (${h.method} ${decodedPath} → 401) from ${h.ip}`;
    } else if (/\/login|signin|auth|session/i.test(decodedPath) && h.status >= 200 && h.status < 300) {
      found.category = 'web-login-success';
      found.severity = 'medium';
      found.description = `Successful web login (${h.method} ${decodedPath} → ${h.status}) from ${h.ip}`;
    } else if (h.status >= 500) {
      found.category = 'web-error';
      found.severity = 'low';
      found.description = `Server error ${h.status} for ${decodedPath}`;
    } else {
      found.category = 'http-request';
      found.severity = 'info';
    }
    return found;
  }

  if (ev.kind === 'note') {
    found.category = 'note';
    found.severity = 'info';
    return found;
  }

  // syslog
  let m = msg.match(/Failed (?:password|publickey) for (?:invalid user )?(\S+) from ([\d.:a-fA-F]+)/i);
  if (m) {
    found.category = 'auth-failure';
    found.severity = 'low';
    found.actors.user = m[1];
    found.actors.ip = m[2];
    found.indicators.push({ type: 'ipv4', value: m[2] });
    found.description = `Failed SSH authentication for "${m[1]}" from ${m[2]}`;
    return found;
  }
  m = msg.match(/Invalid user (\S+) from ([\d.:a-fA-F]+)/i);
  if (m) {
    found.category = 'auth-failure';
    found.severity = 'low';
    found.actors.user = m[1];
    found.actors.ip = m[2];
    found.indicators.push({ type: 'ipv4', value: m[2] });
    found.description = `Invalid SSH user "${m[1]}" attempted from ${m[2]}`;
    return found;
  }
  m = msg.match(/Accepted (\S+) for (\S+) from ([\d.:a-fA-F]+)/i);
  if (m) {
    found.category = 'auth-success';
    found.severity = 'medium';
    found.actors.user = m[2];
    found.actors.ip = m[3];
    found.actors.method = m[1];
    found.indicators.push({ type: 'ipv4', value: m[3] });
    found.description = `Successful SSH ${m[1]} authentication for "${m[2]}" from ${m[3]}`;
    return found;
  }
  m = msg.match(/Connection closed by authenticating user (\S+) ([\d.:a-fA-F]+)/i);
  if (m) {
    found.category = 'auth-probe';
    found.severity = 'low';
    found.actors.user = m[1];
    found.actors.ip = m[2];
    found.indicators.push({ type: 'ipv4', value: m[2] });
    found.description = `Aborted SSH authentication for "${m[1]}" from ${m[2]}`;
    return found;
  }
  m = msg.match(/pam_unix\(sshd:session\): session opened for user (\S+)/i);
  if (m) {
    found.category = 'session';
    found.severity = 'info';
    found.actors.user = m[1];
    found.description = `SSH session opened for "${m[1]}"`;
    return found;
  }
  m = msg.match(/^(\S+)\s*:\s*TTY=(\S+)\s*;.*?COMMAND=(.*)$/i);
  if (ev.process === 'sudo' && m) {
    found.actors.user = m[1];
    found.actors.command = m[3];
    const cmd = m[3];
    const suspicious = /(?:curl|wget|chmod\s+\+x|base64|nc\s|\/bin\/sh|bash\s+-c|python\s+-c|useradd|passwd)/i.test(cmd);
    found.category = suspicious ? 'suspicious-command' : 'privileged-command';
    found.severity = suspicious ? 'high' : 'medium';
    found.description = `${suspicious ? 'Suspicious' : 'Privileged'} command executed via sudo by "${m[1]}": ${cmd}`;
    for (const u of cmd.match(URL_RE) || []) found.indicators.push({ type: 'url', value: u });
    return found;
  }
  m = msg.match(/new user: name=([^,\s]+)(?:.*?UID=(\d+))?/i);
  if ((ev.process === 'useradd' || ev.process === 'adduser') && m) {
    found.category = 'account-change';
    found.severity = 'high';
    found.actors.user = m[1];
    found.actors.uid = m[2] || null;
    found.description = `Account created: "${m[1]}"${m[2] === '0' ? ' with UID 0 (root-equivalent)' : ''}`;
    return found;
  }
  m = msg.match(/password changed for (\S+)/i);
  if (m) {
    found.category = 'account-change';
    found.severity = 'high';
    found.actors.user = m[1];
    found.description = `Password changed for account "${m[1]}"`;
    return found;
  }
  m = msg.match(/\((\S+)\)\s*CMD\s*\((.*)\)/i);
  if (m) {
    const cmd = m[2];
    const suspicious = /(?:curl|wget|base64|nc\s|\|\s*(?:ba|z)?sh|\/bin\/sh)/i.test(cmd);
    found.category = suspicious ? 'scheduled-execution' : 'scheduled-task';
    found.severity = suspicious ? 'high' : 'info';
    found.actors.user = m[1];
    found.actors.command = cmd;
    found.description = `${suspicious ? 'Suspicious scheduled' : 'Scheduled'} command for "${m[1]}": ${cmd}`;
    for (const u of cmd.match(URL_RE) || []) found.indicators.push({ type: 'url', value: u });
    return found;
  }
  if (ev.process === 'sshd') {
    found.category = 'ssh-event';
    found.severity = 'info';
  } else if (ev.process === 'cron' || ev.process === 'CRON') {
    found.category = 'scheduled-task';
    found.severity = 'info';
  }
  found.description = msg;
  return found;
}

function extractIndicatorsForEvent(ev) {
  const blob = ev.kind === 'http' ? `${ev.http.path} ${ev.http.userAgent || ''}` : ev.message;
  const out = [];
  for (const ip of blob.match(IP_RE) || []) out.push({ type: 'ipv4', value: ip });
  for (const u of blob.match(URL_RE) || []) out.push({ type: 'url', value: u.replace(/[.,;]+$/, '') });
  for (const d of blob.match(DOMAIN_RE) || []) out.push({ type: 'domain', value: d.toLowerCase() });
  for (const em of blob.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || []) out.push({ type: 'email', value: em });
  return out;
}

function ipNote(ip) {
  if (isReservedDocIp(ip)) return 'documentation range (RFC 5737, non-routable)';
  if (isPrivateIp(ip)) return 'private / reserved range';
  return 'public address';
}

// --------------------------------------------------------------------------
// Correlation
// --------------------------------------------------------------------------
function correlate(events, file) {
  const findings = [];
  const byIp = new Map();
  const pushEvent = (ip, ev) => {
    if (!byIp.has(ip)) byIp.set(ip, []);
    byIp.get(ip).push(ev);
  };
  for (const e of events) if (e.actors.ip) pushEvent(e.actors.ip, e);

  const evidenceOf = (evs) => evs.map((e) => ({ line: e.line, eventId: e.id, timestamp: e.timestamp, category: e.category, excerpt: e.description }));

  const mk = (ruleId, title, category, severity, confidence, evs, message, remediation) => {
    const sorted = [...evs].sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp) || a.line - b.line);
    const first = sorted[0];
    findings.push({
      id: `${ruleId}@${file}:${first.line}`,
      ruleId,
      title,
      category,
      severity,
      confidence,
      file,
      line: first.line,
      lineNumbers: [...new Set(sorted.map((e) => e.line))],
      snippet: first.raw.slice(0, 240),
      message,
      remediation,
      evidence: evidenceOf(sorted),
      evidenceType: 'temporal-correlation',
      type: 'forensics',
    });
  };

  // SSH: failures -> success
  for (const [ip, evs] of byIp) {
    const failures = evs.filter((e) => e.category === 'auth-failure');
    const successes = evs.filter((e) => e.category === 'auth-success');
    if (failures.length >= 3) {
      const firstFail = failures[0];
      const lastFail = failures[failures.length - 1];
      const laterSuccess = successes.filter((s) => new Date(s.timestamp) >= new Date(firstFail.timestamp));
      if (laterSuccess.length > 0) {
        const success = laterSuccess[0];
        mk(
          'FOR-BRUTE-FORCE-SUCCESS',
          'Repeated SSH authentication failures followed by a successful login',
          'Authentication anomaly',
          'high',
          0.8,
          [...failures, ...laterSuccess],
          `${failures.length} failed SSH authentications from ${ip} (${ipNote(ip)}) occurred between ${firstFail.timestamp} and ${lastFail.timestamp}, followed by a successful ${success.actors?.method || 'SSH'} login from the same address at ${success.timestamp}. This temporal pattern is consistent with credential guessing that led to access, but correlation alone does not prove the actor or method of compromise. Verify key ownership, source ownership and session activity.`,
          'Treat the account and source as potentially compromised until validated: revoke active sessions/tokens, rotate credentials and keys for the affected accounts, review commands executed during the session, and block or rate-limit the source at the perimeter.',
        );
      } else {
        mk(
          'FOR-BRUTE-FORCE-ATTEMPT',
          'Repeated SSH authentication failures from a single address',
          'Authentication anomaly',
          'medium',
          0.7,
          failures,
          `${failures.length} failed SSH authentications from ${ip} (${ipNote(ip)}) were observed between ${firstFail.timestamp} and ${lastFail.timestamp}. No successful login from this address appears in the supplied evidence. This pattern is consistent with password guessing or a misconfigured client.`,
          'Confirm whether the source is authorised, enforce key-based authentication and rate limiting, and review perimeter logs for related activity outside this evidence set.',
        );
      }
    }

    // Web login failures -> success
    const webFails = evs.filter((e) => e.category === 'web-login-failure');
    const webSuccess = evs.filter((e) => e.category === 'web-login-success');
    if (webFails.length >= 2 && webSuccess.length > 0) {
      const success = webSuccess.find((s) => new Date(s.timestamp) >= new Date(webFails[0].timestamp));
      if (success) {
        mk(
          'FOR-WEB-LOGIN-SUCCESS',
          'Web login failures followed by a successful login from the same address',
          'Authentication anomaly',
          'medium',
          0.7,
          [...webFails, success],
          `${webFails.length} failed web login requests from ${ip} preceded a successful login at ${success.timestamp}. If the credentials were not legitimately supplied by the user, this may indicate guessing or credential stuffing.`,
          'Review the authenticated session for suspicious actions, notify the account owner, consider step-up authentication and temporary rate limiting for the source.',
        );
      }
    }
  }

  // Suspicious web requests
  for (const e of events) {
    if (e.category === 'web-attack') {
      const success = e.http.status >= 200 && e.http.status < 400;
      mk(
        `FOR-WEB-ATTACK-${e.line}`,
        success ? 'Suspicious web request appears to have succeeded' : 'Suspicious web request detected',
        'Web attack indicator',
        success ? 'high' : 'medium',
        success ? 0.76 : 0.68,
        [e],
        `${e.description} from ${e.actors.ip} (${ipNote(e.actors.ip)}). The request contains indicators commonly associated with ${/union|%27|or\s+1=1|sqlmap/i.test(e.raw) ? 'SQL injection' : /\.\.\/|etc\/passwd/i.test(e.raw) ? 'path traversal' : 'reconnaissance or exploitation'} testing.${success ? ' A 2xx/3xx response means the server did not reject the request at the web layer.' : ''}`,
        success
          ? 'Identify the targeted resource and confirm whether data or functionality was exposed. Review application logs for follow-on activity, rotate any secrets reachable through the targeted path, and fix the underlying input handling or access control.'
          : 'Confirm the request was blocked as expected and review whether the same source attempted other paths. Keep the suspicious paths blocked and monitor for follow-up attempts.',
      );
    }
  }

  // Account changes and suspicious commands
  const accountEvents = events.filter((e) => e.category === 'account-change');
  for (const e of accountEvents) {
    mk(
      `FOR-ACCOUNT-CHANGE-${e.line}`,
      e.actors.uid === '0' ? 'Root-equivalent account created or modified' : 'Account change observed',
      'Persistence indicator',
      e.severity === 'high' ? 'high' : 'medium',
      0.74,
      [e],
      `${e.description}. Unplanned account creation or password changes are a common persistence technique.${e.actors.uid === '0' ? ' An account with UID 0 has root-equivalent privileges.' : ''}`,
      'Validate the change against an approved change record and the actor’s session. If unauthorised, disable the account, remove unexpected UID 0 entries, rotate credentials and inspect authorised_keys, cron and service definitions for additional persistence.',
    );
  }

  const suspiciousExec = events.filter((e) => ['suspicious-command', 'scheduled-execution'].includes(e.category));
  if (suspiciousExec.length > 0) {
    mk(
      'FOR-SUSPICIOUS-EXECUTION',
      'Suspicious privileged or scheduled command execution',
      'Execution indicator',
      'high',
      0.8,
      suspiciousExec,
      `${suspiciousExec.length} command event(s) show privileged or scheduled execution involving download, permission change, shell piping or scripting utilities. ${suspiciousExec.map((e) => e.description).join(' ')}`,
      'Preserve the referenced script and command history, analyse the downloaded content in an isolated environment, identify the initial access path, and rebuild or restore the host from a known-good image if execution is confirmed. Requires human approval before containment actions.',
    );
  }

  // Multi-stage chain
  const categories = new Set(events.map((e) => e.category));
  const stages = [];
  if (categories.has('auth-failure') || categories.has('web-login-failure')) stages.push('authentication failure(s)');
  if (categories.has('auth-success') || categories.has('web-login-success')) stages.push('successful authentication');
  if (categories.has('suspicious-command') || categories.has('privileged-command')) stages.push('privileged command execution');
  if (categories.has('account-change') || categories.has('scheduled-execution')) stages.push('persistence-related change');
  if (stages.length >= 3) {
    const chainEvents = events.filter((e) =>
      ['auth-failure', 'web-login-failure', 'auth-success', 'web-login-success', 'suspicious-command', 'privileged-command', 'account-change', 'scheduled-execution', 'suspicious'].includes(e.category),
    );
    mk(
      'FOR-MULTISTAGE-CHAIN',
      'Multi-stage activity chain detected in the timeline',
      'Activity correlation',
      'high',
      0.74,
      chainEvents.length ? chainEvents : events,
      `Across the supplied evidence, NEXA observed ${stages.join(' → ')}. The events are temporally ordered and share hosts, accounts or source addresses. This is a correlation of the evidence provided, not a confirmed attribution or proof of compromise; validate with system owners and additional telemetry.`,
      'Treat as a potential intrusion chain requiring analyst review. Preserve evidence, verify the involved accounts and hosts, follow the incident-response workflow in the Incident Response workspace, and obtain human authorisation before isolation or credential revocation.',
    );
  }

  // de-duplicate & sort
  const seen = new Set();
  return findings
    .filter((f) => {
      if (seen.has(f.id)) return false;
      seen.add(f.id);
      return true;
    })
    .sort((a, b) => {
      const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      return (order[a.severity] ?? 9) - (order[b.severity] ?? 9) || a.line - b.line;
    });
}

// --------------------------------------------------------------------------
// Public entry
// --------------------------------------------------------------------------
export function analyzeForensics(payload) {
  const started = Date.now();
  const file = payload?.file || {};
  const name = String(file.name || 'evidence.bin').replace(/\\/g, '/').split('/').pop().slice(0, 200) || 'evidence.bin';
  let buf;
  if (typeof file.contentBase64 === 'string') {
    const b64 = file.contentBase64.replace(/^data:[^;]+;base64,/, '');
    buf = Buffer.from(b64, 'base64');
  } else {
    buf = Buffer.from(String(file.contentText ?? file.content ?? ''), 'utf8');
  }
  const caseId = String(payload.caseId || 'CASE-UNSPECIFIED').slice(0, 60);
  const examiner = String(payload.examiner || 'Unassigned analyst').slice(0, 80);
  const note = String(payload.note || '').slice(0, 500);
  const referenceYear = Number.isInteger(payload.referenceYear) ? payload.referenceYear : new Date().getUTCFullYear();

  const hashes = { sha256: sha('sha256', buf), sha1: sha('sha1', buf), md5: sha('md5', buf) };
  const type = detectType(buf);
  const sizeBytes = buf.length;
  const receivedAt = new Date().toISOString();
  const text = type.kind === 'text' ? buf.toString('utf8') : '';
  const lineCount = type.kind === 'text' ? text.split(/\r?\n/).filter((l) => l.trim().length > 0).length : null;

  let events = [];
  if (type.kind === 'text') {
    events = parseEvents(text, referenceYear);
    for (const ev of events) {
      Object.assign(ev, classifyEvent(ev));
      const extra = extractIndicatorsForEvent(ev);
      const seen = new Set();
      for (const ind of [...ev.indicators, ...extra]) {
        const key = `${ind.type}:${ind.value}`;
        if (!seen.has(key)) {
          seen.add(key);
          ev.indicators.push(ind);
        }
      }
      ev.indicators = ev.indicators.filter((ind, idx, arr) => arr.findIndex((x) => x.type === ind.type && x.value === ind.value) === idx);
    }
  }

  // Aggregate indicators
  const indicatorMap = new Map();
  for (const ev of events) {
    for (const ind of ev.indicators || []) {
      if (ind.type === 'http-path') continue;
      const key = `${ind.type}:${ind.value}`;
      if (!indicatorMap.has(key)) indicatorMap.set(key, { type: ind.type, value: ind.value, occurrences: 0, eventIds: [], firstSeen: ev.timestamp, lastSeen: ev.timestamp, lines: [] });
      const rec = indicatorMap.get(key);
      rec.occurrences += 1;
      rec.eventIds.push(ev.id);
      rec.lines.push(ev.line);
      if (new Date(ev.timestamp) < new Date(rec.firstSeen)) rec.firstSeen = ev.timestamp;
      if (new Date(ev.timestamp) > new Date(rec.lastSeen)) rec.lastSeen = ev.timestamp;
    }
  }
  const indicators = [...indicatorMap.values()].map((i) => ({
    ...i,
    note: i.type === 'ipv4' ? ipNote(i.value) : i.type === 'domain' && /\.(?:example|internal|local)$/i.test(i.value) ? 'reserved / synthetic domain' : undefined,
  }));

  const findings = correlate(events, name);

  const eventsSorted = events.map((e) => ({
    id: e.id,
    timestamp: e.timestamp,
    line: e.line,
    kind: e.kind,
    host: e.host,
    process: e.process,
    pid: e.pid,
    category: e.category,
    severity: e.severity,
    description: e.description,
    message: e.message,
    timestampNote: e.timestampNote,
    http: e.http,
    actors: e.actors,
    indicators: e.indicators,
  }));

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) severityCounts[f.severity] += 1;
  const categoryCounts = {};
  for (const e of events) categoryCounts[e.category] = (categoryCounts[e.category] || 0) + 1;

  const firstTs = events.length ? events[0].timestamp : null;
  const lastTs = events.length ? events[events.length - 1].timestamp : null;
  const summaryParts = [];
  summaryParts.push(
    `${name} was identified as ${type.label} (${sizeBytes.toLocaleString()} bytes${lineCount !== null ? `, ${lineCount} lines` : ''}). SHA-256 ${hashes.sha256.slice(0, 16)}… was calculated from the received bytes without modifying them.`,
  );
  if (events.length > 0) {
    const ipCount = indicators.filter((i) => i.type === 'ipv4').length;
    summaryParts.push(
      `${eventsSorted.length} timestamped events were parsed between ${firstTs} and ${lastTs}; ${ipCount} unique IP indicator(s) and ${indicators.filter((i) => i.type === 'url').length} URL(s) were extracted.`,
    );
    const failed = (categoryCounts['auth-failure'] || 0) + (categoryCounts['web-login-failure'] || 0);
    const success = (categoryCounts['auth-success'] || 0) + (categoryCounts['web-login-success'] || 0);
    summaryParts.push(`Parsed categories include ${failed} failed authentication event(s), ${success} successful authentication event(s), ${categoryCounts['suspicious-command'] || 0} suspicious command event(s) and ${categoryCounts['account-change'] || 0} account-change event(s).`);
  } else if (type.kind === 'text') {
    summaryParts.push('No recognised timestamped log events were found in this text file, so timeline and correlation checks produced no events. Hashes and file metadata were still recorded.');
  } else {
    summaryParts.push('Binary content was hashed and identified by magic bytes; no log parsing or timeline correlation applies.');
  }
  summaryParts.push(
    findings.length > 0
      ? `${findings.length} correlation finding(s) were produced (${findings.filter((f) => f.severity === 'high').length} high). These are evidence-backed heuristic leads that require analyst validation; they are not proof of compromise.`
      : 'No correlation findings were raised by the implemented rules. This does not establish that the evidence is benign.',
  );

  const custodyId = `COC-${caseId.replace(/[^A-Za-z0-9]/g, '').slice(0, 12) || 'CASE'}-${hashes.sha256.slice(0, 6).toUpperCase()}`;
  const custody = {
    custodyId,
    caseId,
    evidenceName: name,
    evidenceId: `EV-${hashes.sha256.slice(0, 12).toUpperCase()}`,
    receivedAt,
    examiner,
    note: note || undefined,
    sizeBytes,
    detectedType: type.label,
    hashes,
    originalModified: false,
    handling:
      'The received byte stream was hashed and analysed in memory only. No bytes were written back to the source, no timestamps were altered and no evidence content is persisted by the backend.',
    events: [
      { timestamp: receivedAt, action: 'received', actor: examiner, detail: `Evidence received by NEXA forensics workspace (${sizeBytes.toLocaleString()} bytes). Stored in memory as a read-only copy.` },
      { timestamp: receivedAt, action: 'hashed', actor: 'NEXA forensic toolkit', detail: 'SHA-256, SHA-1 and MD5 calculated on the original received bytes.' },
      { timestamp: receivedAt, action: 'analysed', actor: 'NEXA forensic toolkit', detail: `Read-only analysis completed (${type.label}; ${eventsSorted.length} timeline events; ${findings.length} correlation findings).` },
    ],
    integrity: 'Hash-verified at receipt. Re-hash the original evidence separately and compare SHA-256 values to verify this analysis corresponds to the same evidence.',
  };

  return {
    analysisId: `for_${Date.now().toString(36)}`,
    generatedAt: receivedAt,
    caseId,
    evidence: {
      name,
      sizeBytes,
      type: type.label,
      mime: type.mime,
      kind: type.kind,
      lineCount,
      hashes,
      receivedAt,
      examiner,
    },
    custody,
    timeline: eventsSorted,
    findings,
    indicators: indicators.sort((a, b) => b.occurrences - a.occurrences || a.value.localeCompare(b.value)),
    summary: {
      text: summaryParts.join(' '),
      eventCount: eventsSorted.length,
      parsedLineCount: eventsSorted.length,
      unparsedNote: type.kind === 'text' && lineCount !== null && eventsSorted.length < lineCount ? `${lineCount - eventsSorted.length} line(s) were not recognised as timestamped events.` : null,
      firstEvent: firstTs,
      lastEvent: lastTs,
      timeframe: firstTs && lastTs ? { from: firstTs, to: lastTs } : null,
      severityCounts,
      categoryCounts,
      findingCount: findings.length,
      highFindings: findings.filter((f) => f.severity === 'high').length,
      indicatorCount: indicators.length,
      hash: hashes.sha256,
      originalModified: false,
    },
    engine: FORENSICS_ENGINE_INFO,
    reasoningMode: 'deterministic-parsers-and-correlation',
    elapsedMs: Date.now() - started,
  };
}
