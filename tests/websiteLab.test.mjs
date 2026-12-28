import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createStore } from '../server/store.mjs';
import { createNexaServer } from '../server/app.mjs';
import { buildConfig, getPublicConfig, parseEnvContent, envLoadResult } from '../server/config.mjs';
import { normaliseTarget, resolveAndValidate, SafetyError } from '../server/engine/website/safety.mjs';
import { startWebsiteLabTargets } from '../server/websiteLabTarget.mjs';
import { evaluateSpf, evaluateDmarc, parseSetCookies } from '../server/engine/website/websiteChecks.mjs';

const BASE_ENV = { GROQ_API_KEY: 'unit-test-key-not-real', GROQ_MODEL: 'openai/gpt-oss-120b', NEXA_GROQ_ENABLED: 'false', WHISPER_SIZE: 'small' };

let labTargets;

before(async () => {
  labTargets = await startWebsiteLabTargets({ httpPort: 0, httpsPort: 0 });
});

after(async () => {
  if (labTargets) await labTargets.close();
});

async function startApp({ env = {}, resolver, fetchImpl, intelligence } = {}) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexa-ws-api-'));
  const store = createStore({ dataDir });
  const config = buildConfig({ ...BASE_ENV, ...env });
  const server = createNexaServer({ store, config, enableStatic: false, resolver, fetchImpl, websiteIntelligence: intelligence });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  async function req(method, p, { body, session = 'ws-test' } = {}) {
    const headers = { 'x-nexa-session': session };
    if (body !== undefined) headers['content-type'] = 'application/json';
    const res = await fetch(base + p, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
    const buf = Buffer.from(await res.arrayBuffer());
    const text = buf.toString('utf8');
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = null;
    }
    return { status: res.status, data, text, buffer: buf, headers: res.headers };
  }
  return {
    base,
    store,
    server,
    config,
    req,
    close: async () => {
      await new Promise((resolve) => server.close(resolve));
      fs.rmSync(dataDir, { recursive: true, force: true });
    },
  };
}

async function pollAssessment(app, id, session, timeoutMs = 25000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const res = await app.req('GET', `/api/website-lab/assessments/${encodeURIComponent(id)}`, { session });
    assert.equal(res.status, 200, `poll failed: ${res.status} ${res.text?.slice(0, 120)}`);
    const a = res.data.assessment;
    if (['completed', 'failed', 'cancelled'].includes(a.status)) return a;
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error('Timed out waiting for assessment');
}

// ---------------------------------------------------------------------------
// Configuration & .env handling
// ---------------------------------------------------------------------------
test('existing .env is loaded without exposing the API key and configuration stays dynamic', () => {
  assert.equal(envLoadResult.present, true, '.env must exist in project root');
  assert.ok(envLoadResult.keys.includes('GROQ_API_KEY'));
  assert.ok(envLoadResult.keys.includes('GROQ_MODEL'));
  assert.ok(envLoadResult.keys.includes('NEXA_GROQ_ENABLED'));
  assert.ok(envLoadResult.keys.includes('WHISPER_SIZE'));
  const actualKey = process.env.GROQ_API_KEY;
  assert.ok(actualKey && actualKey.length > 10, 'existing key must be loaded server-side');
  const pub = getPublicConfig();
  const serialised = JSON.stringify(pub);
  assert.equal(serialised.includes(actualKey), false, 'public config must never contain the API key');
  assert.equal('apiKey' in pub.groq, false);
  assert.equal(pub.groq.model, process.env.GROQ_MODEL);
  assert.equal(pub.websiteLab.labMode, false, '.env must not silently enable local lab mode');

  // Dynamic model + flags from environment
  const cfgA = buildConfig({ ...BASE_ENV, GROQ_MODEL: '/models/custom-llm', NEXA_GROQ_ENABLED: 'true' });
  assert.equal(cfgA.groq.model, '/models/custom-llm');
  assert.equal(cfgA.groq.enabled, true);
  assert.equal(getPublicConfig(cfgA).groq.ready, true);
  const cfgB = buildConfig({ ...BASE_ENV, NEXA_GROQ_ENABLED: 'false' });
  assert.equal(cfgB.groq.enabled, false);
  assert.equal(getPublicConfig(cfgB).groq.status, 'disabled');
  const cfgC = buildConfig({ ...BASE_ENV, NEXA_GROQ_ENABLED: 'true', GROQ_API_KEY: '', GROQ_MODEL: '' });
  assert.equal(cfgC.groq.enabled, true);
  assert.equal(cfgC.groq.configured, false);
  assert.equal(getPublicConfig(cfgC).groq.ready, false);
  assert.equal(getPublicConfig(cfgC).groq.status, 'enabled-missing-configuration');
  assert.equal(getPublicConfig(cfgC).groq.whisperSize, 'small');
});

test('env parsing supports quotes/comments, .env.example has placeholders only and .env is git-ignored', () => {
  const parsed = parseEnvContent('# comment\nA=1\nexport B="two words"\nC=\'three # not comment\'\nD=value # trailing comment\nBAD LINE');
  assert.deepEqual(parsed, { A: '1', B: 'two words', C: 'three # not comment', D: 'value' });
  const example = fs.readFileSync(path.resolve('.env.example'), 'utf8');
  for (const key of ['GROQ_API_KEY', 'GROQ_MODEL', 'NEXA_GROQ_ENABLED', 'WHISPER_SIZE']) assert.ok(example.includes(`${key}=`), `shadow example missing ${key}`);
  assert.match(example, /GROQ_API_KEY=your_groq_api_key_here/);
  const actualKey = process.env.GROQ_API_KEY;
  assert.equal(example.includes(actualKey), false, '.env.example must not contain real credentials');
  const gitignore = fs.readFileSync(path.resolve('.gitignore'), 'utf8');
  assert.match(gitignore, /^\.env$/m);
});

// ---------------------------------------------------------------------------
// SSRF / target validation
// ---------------------------------------------------------------------------
test('target validation enforces schemes, ports, credentials and public-only policy', async () => {
  const ok = normaliseTarget('example.org');
  assert.equal(ok.href, 'https://example.org/');
  assert.equal(ok.port, 443);
  for (const [bad, status, code] of [
    ['file:///etc/passwd', 400, 'UNSUPPORTED_SCHEME'],
    ['ftp://example.org/', 400, 'UNSUPPORTED_SCHEME'],
    ['https://user:pass@example.org/', 400, 'EMBEDDED_CREDENTIALS'],
    ['https://example.org:8443/', 403, 'PORT_RESTRICTED'],
    ['http://example.org:22/', 403, 'PORT_RESTRICTED'],
    ['http://localhost/', 403, 'PRIVATE_TARGET'],
    ['http://127.0.0.1/', 403, 'PRIVATE_TARGET'],
    ['http://[::1]/', 403, 'PRIVATE_TARGET'],
    ['http://printer.local/', 403, 'PRIVATE_TARGET'],
    ['http://service.internal/', 403, 'PRIVATE_TARGET'],
  ]) {
    assert.throws(() => normaliseTarget(bad), (err) => err instanceof SafetyError && err.status === status && err.code === code, `expected ${bad} to be rejected with ${code}`);
  }
  // IP range policy (RRD/private/metadata/reserved) — no network required for literal IPs
  for (const ipUrl of ['http://127.0.0.1/', 'http://10.0.0.1/', 'http://172.16.0.5/', 'http://192.168.1.1/', 'http://169.254.169.254/latest/meta-data/', 'http://100.64.0.1/', 'http://[fd00::1]/', 'http://[::1]/', 'http://0.0.0.0/']) {
    const t = (() => {
      try {
        return normaliseTarget(ipUrl);
      } catch {
        return null;
      }
    })();
    if (t) await assert.rejects(() => resolveAndValidate(t), (err) => err.status === 403, `expected ${ipUrl} blocked by IP policy`);
    else assert.ok(true, `${ipUrl} already blocked statically`);
  }
  const publicT = normaliseTarget('http://93.184.216.34/');
  const resolved = await resolveAndValidate(publicT);
  assert.equal(resolved.primary, '93.184.216.34');
});

test('DNS resolution policy blocks private answers, mixed answers and DNS rebinding', async () => {
  const target = normaliseTarget('https://public.example/');
  const okResolver = { lookup: async () => [{ address: '93.184.216.34', family: 4 }] };
  const ok = await resolveAndValidate(target, { resolver: okResolver });
  assert.deepEqual(ok.ips, ['93.184.216.34']);

  const privateResolver = { lookup: async () => [{ address: '10.0.0.9', family: 4 }] };
  await assert.rejects(() => resolveAndValidate(target, { resolver: privateResolver }), (e) => e.status === 403 && e.code === 'BLOCKED_ADDRESS');

  const mixedResolver = { lookup: async () => [{ address: '93.184.216.34', family: 4 }, { address: '127.0.0.1', family: 4 }] };
  await assert.rejects(() => resolveAndValidate(target, { resolver: mixedResolver }), /non-public address/);

  // DNS rebinding simulation: first answer public (allowed), second answer link-local/metadata (must be re-validated and rejected).
  let calls = 0;
  const rebindingResolver = {
    lookup: async () => {
      calls += 1;
      return calls === 1 ? [{ address: '93.184.216.34', family: 4 }] : [{ address: '169.254.169.254', family: 4 }];
    },
  };
  const first = await resolveAndValidate(target, { resolver: rebindingResolver });
  assert.equal(first.primary, '93.184.216.34');
  await assert.rejects(() => resolveAndValidate(target, { resolver: rebindingResolver }), (e) => e.status === 403 && e.code === 'BLOCKED_ADDRESS');
  assert.equal(calls, 2);
});

test('local laboratory mode is loopback-only, explicit-port and separately scoped', async () => {
  const t = normaliseTarget('http://127.0.0.1:8899/', { labMode: true });
  assert.equal(t.isLabTarget, true);
  assert.throws(() => normaliseTarget('https://example.org/', { labMode: true }), (e) => e.code === 'LAB_SCOPE');
  assert.throws(() => normaliseTarget('http://localhost/', { labMode: true }), (e) => e.code === 'LAB_PORT_RESTRICTED');
  assert.throws(() => normaliseTarget('http://127.0.0.1:8899/', { labMode: true, allowedLabPorts: [8898] }), (e) => e.code === 'LAB_PORT_RESTRICTED');
  assert.ok(normaliseTarget('http://127.0.0.1:8899/', { labMode: true, allowedLabPorts: [8899] }));

  // Localhost resolving to a non-loopback address must be rejected even in lab mode.
  const badLocalResolver = { lookup: async () => [{ address: '10.1.2.3', family: 4 }] };
  await assert.rejects(() => resolveAndValidate(normaliseTarget('http://localhost:8899/', { labMode: true }), { labMode: true, resolver: badLocalResolver }), (e) => e.status === 403 && e.code === 'LAB_SCOPE');
  const goodLocalResolver = { lookup: async () => [{ address: '127.0.0.1', family: 4 }] };
  const local = await resolveAndValidate(normaliseTarget('http://localhost:8899/', { labMode: true }), { labMode: true, resolver: goodLocalResolver });
  assert.equal(local.primary, '127.0.0.1');
});

test('SPF, DMARC and cookie parsers evaluate policy and redact cookie values', () => {
  assert.equal(evaluateSpf([]).status, 'missing');
  assert.equal(evaluateSpf(['v=spf1 include:_spf.example -all']).status, 'fail');
  assert.equal(evaluateSpf(['v=spf1 +all']).status, 'permissive');
  assert.equal(evaluateSpf(['v=spf1 include:x.example']).status, 'no-all');
  assert.equal(evaluateSpf(['v=spf1 mx ~all']).status, 'softfail');
  assert.equal(evaluateDmarc([]).status, 'missing');
  assert.equal(evaluateDmarc(['v=DMARC1; p=none; rua=mailto:a@b.example']).status, 'none');
  assert.equal(evaluateDmarc(['v=DMARC1; p=reject; sp=quarantine']).status, 'reject');
  assert.equal(evaluateDmarc(['v=DMARC1; rua=mailto:a@b.example']).status, 'invalid');
  const cookies = parseSetCookies(['session=super-secret-value; Path=/; Max-Age=3600', 'prefs=abc; Path=/; SameSite=Lax']);
  assert.equal(cookies.length, 2);
  assert.equal(JSON.stringify(cookies).includes('super-secret-value'), false);
  assert.equal(JSON.stringify(cookies).includes('abc'), false);
  assert.equal(cookies[0].httpOnly, false);
  assert.equal(cookies[0].secure, false);
  assert.equal(cookies[0].sameSite, null);
  assert.equal(cookies[1].sameSite, 'lax');
});

// ---------------------------------------------------------------------------
// Real assessment against controlled local lab (HTTP)
// ---------------------------------------------------------------------------
test('full Website Security Lab assessment against the real loopback target produces evidence, score, reports, interpretation and Q&A', async () => {
  const app = await startApp({ env: { NEXA_WEBSITE_LAB_LOCAL_MODE: 'true', NEXA_WEBSITE_LAB_PORTS: `${labTargets.httpPort},${labTargets.httpsPort}` } });
  try {
    // Config endpoint is safe
    const cfg = await app.req('GET', '/api/website-lab/config');
    assert.equal(cfg.status, 200);
    assert.equal(cfg.data.groq.enabled, false);
    assert.equal(cfg.data.groq.model, 'openai/gpt-oss-120b');
    assert.equal(cfg.data.groq.whisperSize, 'small');
    assert.equal(cfg.data.websiteLab.labMode, true);
    assert.equal(JSON.stringify(cfg.data).includes(process.env.GROQ_API_KEY), false);

    // Authorisation gate
    const noAuth = await app.req('POST', '/api/website-lab/assessments', { body: { url: labTargets.httpUrl } });
    assert.equal(noAuth.status, 400);
    assert.match(noAuth.data.error, /authorisation|authorization|confirm/i);
    const falseAuth = await app.req('POST', '/api/website-lab/assessments', { body: { url: labTargets.httpUrl, authorisationConfirmed: false } });
    assert.equal(falseAuth.status, 400);

    // Outside loopback is rejected even in lab mode
    const scope = await app.req('POST', '/api/website-lab/assessments', { body: { url: 'https://example.com/', authorisationConfirmed: true } });
    assert.equal(scope.status, 403);

    const created = await app.req('POST', '/api/website-lab/assessments', { body: { url: labTargets.httpUrl, authorisationConfirmed: true }, session: 'ws-a' });
    assert.equal(created.status, 202);
    const id = created.data.assessment.id;
    assert.match(created.data.assessment.reference, /^NEXA-WS-\d{8}-[A-F0-9]{4}$/);
    const a = await pollAssessment(app, id, 'ws-a', 30000);
    assert.equal(a.status, 'completed', `assessment failed: ${a.error?.message}`);
    assert.equal(a.target.hostname, '127.0.0.1');
    assert.equal(a.environment, 'local-lab');
    assert.ok(a.completedAt && a.durationMs >= 0);
    assert.ok(Array.isArray(a.checks) && a.checks.length === 9);
    const checkById = Object.fromEntries(a.checks.map((c) => [c.id, c]));
    assert.equal(checkById['target-validation'].status, 'completed');
    assert.equal(checkById['dns-email'].status, 'not-tested'); // loopback lab host
    assert.equal(checkById['https-tls'].status, 'completed');
    assert.equal(checkById['http-headers'].status, 'completed');
    assert.equal(checkById['cookies'].status, 'completed');
    assert.equal(checkById['public-exposure'].status, 'completed');
    assert.equal(checkById['fingerprinting'].status, 'completed');
    assert.equal(checkById['vulnerability-intel'].status, 'completed');
    assert.equal(checkById['scoring'].status, 'completed');
    assert.equal(a.coverage.percent, 88); // 7 of 8 coverage checks completed
    assert.equal(a.coverage.completed, 7);
    assert.equal(a.coverage.planned, 8);
    assert.ok(a.score && a.score.value >= 0 && a.score.value <= 95);
    assert.equal(a.score.maxScore, 95);
    assert.equal(a.score.isProof, false);
    assert.match(a.score.methodologySummary, /maximum score is 95/i);
    assert.equal(a.score.rating, a.score.value < 40 ? 'Poor' : a.score.value < 60 ? 'Weak' : a.score.value < 80 ? 'Moderate' : 'Strong');

    const byRule = (ruleId) => a.findings.find((f) => f.ruleId === ruleId);
    for (const rule of ['WEB-TRANSPORT-HTTP', 'WEB-COOKIE-MISSING-ATTRS', 'WEB-HDR-CSP-MISSING', 'WEB-HDR-XCTO-MISSING', 'WEB-HDR-XFO-MISSING', 'WEB-HDR-REFERRER-MISSING', 'WEB-HDR-PERMISSIONS-MISSING', 'WEB-EXPOSURE-env', 'WEB-EXPOSURE-gitHEAD', 'WEB-EXPOSURE-backupzip', 'WEB-EXPOSURE-serverstatus', 'WEB-EXPOSURE-DIRECTORY-LISTING', 'WEB-EXPOSURE-SOURCEMAP', 'WEB-VULN-JQUERY-XSS', 'WEB-VULN-BOOTSTRAP-XSS', 'WEB-INFO-VERSION-DISCLOSURE', 'WEB-INFO-HTML-COMMENTS', 'WEB-INFO-ROBOTS-PATHS']) {
      assert.ok(byRule(rule), `expected finding ${rule}`);
    }
    // Every finding has the required classification/evidence fields
    for (const f of a.findings) {
      assert.ok(f.id && f.title && f.category && f.endpoint);
      assert.ok(['critical', 'high', 'medium', 'low', 'informational'].includes(f.severity));
      assert.ok(['CONFIRMED', 'POTENTIAL', 'NOT VERIFIED', 'NOT TESTED', 'INFORMATIONAL'].includes(f.verification));
      assert.ok(typeof f.confidence === 'number' && f.confidence > 0 && f.confidence <= 1);
      assert.ok(f.evidenceSummary && f.explanation && f.impact && f.remediation);
      assert.ok(Array.isArray(f.evidenceRecords) && f.evidenceRecords.length >= 1);
      assert.ok(Array.isArray(f.references));
    }
    // Sorting: severity order
    const sevIdx = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
    for (let i = 1; i < a.findings.length; i++) assert.ok(sevIdx[a.findings[i - 1].severity] <= sevIdx[a.findings[i].severity]);

    // Actual detection specifics
    assert.equal(byRule('WEB-TRANSPORT-HTTP').severity, 'high');
    assert.equal(byRule('WEB-TRANSPORT-HTTP').verification, 'CONFIRMED');
    const cookieFindings = a.findings.filter((f) => f.ruleId === 'WEB-COOKIE-MISSING-ATTRS');
    assert.ok(cookieFindings.some((f) => /"session"/.test(f.title) && f.severity === 'high' && /HttpOnly/.test(f.title)));
    assert.ok(cookieFindings.some((f) => /"prefs"/.test(f.title) && f.severity === 'medium' && !/SameSite/.test(f.title)));
    assert.equal(a.cookies.length, 2);
    for (const c of a.cookies) {
      assert.equal(c.valueRedacted, true);
      assert.equal('value' in c, false);
      assert.ok(c.name === 'session' || c.name === 'prefs');
    }
    // Exposure: sensitive probes use HEAD, body not downloaded; directory listing and source map confirmed; potential classification
    for (const p of a.exposure.sensitivePaths.filter((x) => x.path === '/.env' || x.path === '/.git/HEAD' || x.path === '/backup.zip')) {
      assert.equal(p.bodyDownloaded, false);
    }
    assert.equal(byRule('WEB-EXPOSURE-env').verification, 'POTENTIAL');
    assert.equal(byRule('WEB-EXPOSURE-env').cwe, 'CWE-538');
    assert.equal(byRule('WEB-EXPOSURE-DIRECTORY-LISTING').verification, 'CONFIRMED');
    assert.equal(byRule('WEB-EXPOSURE-SOURCEMAP').verification, 'CONFIRMED');
    // Vulnerability intelligence: version evidence + POTENTIAL, never CONFIRMED
    assert.equal(byRule('WEB-VULN-JQUERY-XSS').verification, 'POTENTIAL');
    assert.equal(byRule('WEB-VULN-JQUERY-XSS').cve, 'CVE-2020-11022 / CVE-2020-11023');
    assert.match(byRule('WEB-VULN-JQUERY-XSS').intelligenceSource, /Bundled website-technology vulnerability snapshot/);
    assert.equal(byRule('WEB-VULN-JQUERY-XSS').cwe, 'CWE-79');
    assert.ok(a.technologies.some((t) => t.name === 'jQuery' && t.version === '3.4.1'));
    assert.ok(a.technologies.some((t) => t.name === 'Bootstrap' && t.version === '3.3.7'));
    assert.ok(a.technologies.some((t) => /NEXA Lab CMS/i.test(t.name) && t.version === '1.2.3'));

    // No secrets or cookie values stored anywhere in the assessment
    const json = JSON.stringify(a);
    for (const forbidden of ['lab-demo-session-7f3a9c', 'not-a-real-secret', process.env.GROQ_API_KEY, 'unit-test-key-not-real']) {
      assert.equal(json.includes(forbidden), false, `assessment leaked sensitive token: ${forbidden.slice(0, 8)}…`);
    }

    // Interpretation (Groq disabled -> local deterministic fallback)
    const interp = await app.req('POST', `/api/website-lab/assessments/${id}/interpret`, { body: {}, session: 'ws-a' });
    assert.equal(interp.status, 200);
    assert.equal(interp.data.interpretation.usedGroq, false);
    assert.equal(interp.data.interpretation.provider, 'local-fallback');
    assert.match(interp.data.interpretation.fallbackReason, /disabled/i);
    assert.ok(interp.data.interpretation.summary.length > 20);
    assert.ok(interp.data.interpretation.executiveSummary.length > 20);
    assert.ok(interp.data.interpretation.plainLanguage.length > 20);
    const validIds = new Set(a.findings.map((f) => f.id));
    for (const p of interp.data.interpretation.priorities) assert.ok(validIds.has(p.findingId));
    assert.ok(interp.data.interpretation.priorities.length >= 1);
    assert.ok(interp.data.interpretation.caveats.length >= 1);
    const cached = await app.req('POST', `/api/website-lab/assessments/${id}/interpret`, { body: {}, session: 'ws-a' });
    assert.equal(cached.data.interpretation.generatedAt, interp.data.interpretation.generatedAt);

    // Q&A grounding (local fallback)
    const askTop = await app.req('POST', `/api/website-lab/assessments/${id}/ask`, { body: { question: 'What are the most serious weaknesses?' }, session: 'ws-a' });
    assert.equal(askTop.status, 200);
    assert.equal(askTop.data.usedGroq, false);
    assert.ok(askTop.data.answer.length > 30);
    assert.ok(askTop.data.citedFindingIds.length >= 1);
    for (const cid of askTop.data.citedFindingIds) assert.ok(validIds.has(cid));
    const askScore = await app.req('POST', `/api/website-lab/assessments/${id}/ask`, { body: { question: 'How is the score calculated?' }, session: 'ws-a' });
    assert.match(askScore.data.answer, /maximum is 95|95/);
    assert.match(askScore.data.answer, /coverage/i);
    const askFix = await app.req('POST', `/api/website-lab/assessments/${id}/ask`, { body: { question: 'Why is the finding "Environment configuration file appears publicly accessible" dangerous and how do I fix it?' }, session: 'ws-a' });
    assert.ok(askFix.data.citedFindingIds.includes(byRule('WEB-EXPOSURE-env').id));
    assert.match(askFix.data.answer, /remediat|remove|block|rotate/i);
    const askChanged = await app.req('POST', `/api/website-lab/assessments/${id}/ask`, { body: { question: 'What changed since the previous assessment?' }, session: 'ws-a' });
    assert.match(askChanged.data.answer, /no earlier completed assessment|not have a completed|previous assessment/i);
    const emptyQ = await app.req('POST', `/api/website-lab/assessments/${id}/ask`, { body: { question: '   ' }, session: 'ws-a' });
    assert.equal(emptyQ.status, 400);

    // Reports: PDF, JSON, Markdown with safe contents
    const pdf = await app.req('GET', `/api/website-lab/assessments/${id}/report?format=pdf`, { session: 'ws-a' });
    assert.equal(pdf.status, 200);
    assert.match(pdf.headers.get('content-type'), /application\/pdf/);
    assert.match(pdf.headers.get('content-disposition'), /attachment; filename="nexa-website-assessment-NEXA-WS-.*\.pdf"/);
    assert.equal(pdf.buffer.subarray(0, 5).toString(), '%PDF-');
    assert.ok(pdf.buffer.length > 5000);
    const pdfText = pdf.buffer.toString('latin1');
    assert.equal(pdfText.includes('lab-demo-session-7f3a9c'), false);
    assert.equal(pdfText.includes(process.env.GROQ_API_KEY), false);
    const jsonReport = await app.req('GET', `/api/website-lab/assessments/${id}/report?format=json`, { session: 'ws-a' });
    assert.equal(jsonReport.status, 200);
    assert.equal(jsonReport.data.report.reference, a.reference);
    assert.equal(jsonReport.data.assessment.findings.length, a.findings.length);
    assert.equal(jsonReport.text.includes('lab-demo-session-7f3a9c'), false);
    assert.equal(jsonReport.text.includes(process.env.GROQ_API_KEY), false);
    assert.match(jsonReport.data.assessment.interpretation.provider, /local-fallback/);
    const mdReport = await app.req('GET', `/api/website-lab/assessments/${id}/report?format=md`, { session: 'ws-a' });
    assert.equal(mdReport.status, 200);
    assert.match(mdReport.text, /# Website Security Assessment/);
    assert.match(mdReport.text, /## 2. Security score and coverage/);
    assert.match(mdReport.text, /Deterministic local fallback/);
    assert.equal(mdReport.text.includes('lab-demo-session-7f3a9c'), false);
    const badFormat = await app.req('GET', `/api/website-lab/assessments/${id}/report?format=docx`, { session: 'ws-a' });
    assert.equal(badFormat.status, 400);

    // Assessment saved as a report + session artifact
    const reports = await app.req('GET', '/api/reports?kind=website', { session: 'ws-a' });
    assert.equal(reports.status, 200);
    assert.ok(reports.data.reports.some((r) => r.title.includes(a.target.hostname)));
    const hist = await app.req('GET', '/api/memory/overview', { session: 'ws-a' });
    assert.ok(hist.data.sessionArtifacts.some((x) => x.kind === 'website'));

    // Session isolation: another session cannot view, ask, interpret, report, compare or delete
    const other = 'ws-b';
    assert.equal((await app.req('GET', '/api/website-lab/assessments', { session: other })).data.assessments.length, 0);
    for (const [method, p, body] of [
      ['GET', `/api/website-lab/assessments/${id}`],
      ['POST', `/api/website-lab/assessments/${id}/interpret`, {}],
      ['POST', `/api/website-lab/assessments/${id}/ask`, { question: 'What are the most serious weaknesses?' }],
      ['POST', `/api/website-lab/assessments/${id}/cancel`, {}],
      ['DELETE', `/api/website-lab/assessments/${id}`],
    ]) {
      const r = await app.req(method, p, { body, session: other });
      assert.ok(r.status === 403 || r.status === 404, `${method} ${p} should not be accessible cross-session (got ${r.status})`);
    }
    assert.ok([403, 404].includes((await app.req('GET', `/api/website-lab/assessments/${id}/report?format=json`, { session: other })).status));

    // History for owner
    const list = await app.req('GET', '/api/website-lab/assessments', { session: 'ws-a' });
    assert.equal(list.data.assessments.length, 1);
    assert.equal(list.data.assessments[0].id, id);
    assert.equal(list.data.assessments[0].score.value, a.score.value);
  } finally {
    await app.close();
  }
});

test('HTTPS lab target detects self-signed certificate, missing HSTS and evaluates TLS metadata', async () => {
  const app = await startApp({ env: { NEXA_WEBSITE_LAB_LOCAL_MODE: 'true', NEXA_WEBSITE_LAB_PORTS: `${labTargets.httpPort},${labTargets.httpsPort}` } });
  try {
    const created = await app.req('POST', '/api/website-lab/assessments', { body: { url: labTargets.httpsUrl, authorisationConfirmed: true }, session: 'ws-https' });
    assert.equal(created.status, 202);
    const a = await pollAssessment(app, created.data.assessment.id, 'ws-https', 30000);
    assert.equal(a.status, 'completed', `HTTPS assessment failed: ${a.error?.message}`);
    assert.equal(a.tls.available, true);
    assert.equal(a.tls.authorized, false);
    assert.ok(a.tls.authorizationError && /SELF_SIGNED|DEPTH_ZERO|UNABLE_TO_VERIFY|CERT/i.test(a.tls.authorizationError));
    assert.ok(a.tls.protocol && /^TLSv1\.[23]$/.test(a.tls.protocol));
    assert.ok(a.tls.certificate && a.tls.certificate.subjectCN);
    assert.ok(a.tls.certificate.validTo);
    assert.equal(a.tls.certificate.fingerprint256.length > 20, true);
    const tlsFinding = a.findings.find((f) => f.checkId === 'https-tls' && /certificate/i.test(f.title) && f.severity === 'high');
    assert.ok(tlsFinding, 'expected certificate validation finding');
    assert.equal(tlsFinding.verification, 'CONFIRMED');
    assert.ok(tlsFinding.cwe === 'CWE-295');
    assert.equal(a.findings.some((f) => f.ruleId === 'WEB-TRANSPORT-HTTP'), false, 'HTTPS target should not be reported as plaintext HTTP');
    assert.ok(a.findings.some((f) => f.ruleId === 'WEB-HDR-HSTS-MISSING'), 'HTTPS response is missing HSTS');
    // HTTPS target still has header/cookie/exposure findings on the lab app
    assert.ok(a.findings.some((f) => f.ruleId === 'WEB-HDR-CSP-MISSING'));
    assert.ok(a.findings.some((f) => f.ruleId === 'WEB-EXPOSURE-DIRECTORY-LISTING'));
    assert.ok(a.score && a.score.value <= 95);
    assert.equal(JSON.stringify(a).includes('lab-demo-session-7f3a9c'), false);
  } finally {
    await app.close();
  }
});
