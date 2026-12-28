import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { createStore } from '../server/store.mjs';
import { createNexaServer } from '../server/app.mjs';
import { buildConfig, getPublicConfig } from '../server/config.mjs';
import { createGroqClient, buildModelEvidence } from '../server/engine/groq.mjs';
import { createWebsiteIntelligence, buildLocalInterpretation } from '../server/engine/website/interpretation.mjs';
import { startWebsiteLabTargets } from '../server/websiteLabTarget.mjs';
import { handleBrainChat } from '../server/engine/brain.mjs';

const BASE_ENV = { GROQ_API_KEY: 'unit-test-key-not-real', GROQ_MODEL: 'openai/gpt-oss-120b', NEXA_GROQ_ENABLED: 'false', WHISPER_SIZE: 'small' };
let labTargets;

before(async () => {
  labTargets = await startWebsiteLabTargets({ httpPort: 0, httpsPort: 0 });
});
after(async () => {
  if (labTargets) await labTargets.close();
});

function sampleAssessment() {
  return {
    id: 'ws_sample_1',
    reference: 'NEXA-WS-TEST-0001',
    target: { hostname: 'shop.example', origin: 'https://shop.example', scheme: 'https', port: 443 },
    status: 'completed',
    environment: 'local-lab',
    completedAt: '2026-01-01T00:00:00.000Z',
    score: { value: 62, rating: 'Moderate', maxScore: 95, methodologySummary: 'score method', severityCounts: { high: 1, medium: 1, low: 0 }, verificationCounts: { CONFIRMED: 2 } },
    coverage: { percent: 88, completed: 7, planned: 8, notTested: 1 },
    checks: [{ id: 'http-headers', label: 'HTTP security headers', status: 'completed', detail: 'headers checked' }],
    technologies: [{ name: 'jQuery', version: '3.4.1', sourceTypes: ['public asset filename'], evidence: ['jquery-3.4.1.min.js'] }],
    findings: [
      { id: 'WEB-HDR-CSP-MISSING:root', ruleId: 'WEB-HDR-CSP-MISSING', title: 'Content-Security-Policy header is missing', category: 'HTTP Security Headers', severity: 'high', verification: 'CONFIRMED', confidence: 0.95, endpoint: '/', cwe: 'CWE-693', cve: null, evidenceSummary: 'CSP absent', explanation: 'No CSP means fewer defences.', impact: 'Injection impact rises.', remediation: 'Define a restrictive CSP.' },
      { id: 'WEB-COOKIE-MISSING-ATTRS:root:session', ruleId: 'WEB-COOKIE-MISSING-ATTRS', title: 'Cookie "session" is missing HttpOnly', category: 'Cookie Security', severity: 'medium', verification: 'CONFIRMED', confidence: 0.9, endpoint: '/', cwe: 'CWE-1004', cve: null, evidenceSummary: 'cookie attrs', explanation: 'Scripts can read cookie.', impact: 'Session theft risk.', remediation: 'Set HttpOnly, Secure, SameSite.' },
    ],
    limitations: ['Limited external assessment.'],
  };
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json' } });
}

function groqResponse(contentObj, model = 'openai/gpt-oss-120b') {
  return jsonResponse({ id: 'chatcmpl-test', model, choices: [{ index: 0, message: { role: 'assistant', content: typeof contentObj === 'string' ? contentObj : JSON.stringify(contentObj) }, finish_reason: 'stop' }], usage: { prompt_tokens: 100, completion_tokens: 80 } });
}

function enabledConfig(extra = {}) {
  return buildConfig({ ...BASE_ENV, NEXA_GROQ_ENABLED: 'true', ...extra });
}

// ---------------------------------------------------------------------------
// Groq client (unit tests with injected fetch; no network / no real key)
// ---------------------------------------------------------------------------
test('Groq client is disabled cleanly and never calls fetch when NEXA_GROQ_ENABLED is false', async () => {
  let calls = 0;
  const cfg = buildConfig({ ...BASE_ENV, NEXA_GROQ_ENABLED: 'false' });
  assert.equal(cfg.groq.enabled, false);
  const client = createGroqClient(cfg, { fetchImpl: async () => { calls += 1; throw new Error('must not call'); } });
  assert.equal(client.status.ready, false);
  const res = await client.interpretAssessment(sampleAssessment());
  assert.equal(res.ok, false);
  assert.equal(res.errorCode, 'disabled');
  assert.equal(calls, 0);
  const ans = await client.answerQuestion({ assessment: sampleAssessment(), question: 'What are the most serious weaknesses?' });
  assert.equal(ans.ok, false);
  assert.equal(ans.errorCode, 'disabled');
  assert.equal(calls, 0);
  // Public config must never contain the secret
  const pub = getPublicConfig(cfg);
  assert.equal(JSON.stringify(pub).includes('unit-test-key-not-real'), false);
  assert.equal('apiKey' in pub.groq, false);
});

test('Groq client requests the configured model, validates structured output and strips unknown finding IDs', async () => {
  const cfg = enabledConfig({ GROQ_MODEL: '/custom/dynamic-model-v2' });
  const requests = [];
  const client = createGroqClient(cfg, {
    fetchImpl: async (url, opts) => {
      const body = JSON.parse(opts.body);
      requests.push({ url, method: opts.method, headers: opts.headers, body });
      return groqResponse(
        {
          summary: '  Technical summary  ',
          executiveSummary: 'Executive summary for decision makers.',
          plainLanguage: 'Plain words explanation.',
          priorities: [
            { findingId: 'WEB-HDR-CSP-MISSING:root', whyFirst: 'Highest weighted finding.', remediation: 'Deploy CSP.' },
            { findingId: 'INVENTED-ID', whyFirst: 'Should be dropped.', remediation: 'n/a' },
          ],
          correlations: [
            { findingIds: ['WEB-HDR-CSP-MISSING:root', 'NOT-REAL'], insight: 'Both affect browser protections.' },
            { findingIds: ['ONLY-FAKE'], insight: 'Dropped entirely.' },
          ],
          caveats: ['Potential items need confirmation.', '  '],
          unexpectedExtraField: 'ignored',
        },
        '/custom/dynamic-model-v2',
      );
    },
  });
  assert.equal(client.status.ready, true);
  const evidence = buildModelEvidence(sampleAssessment());
  assert.equal(evidence.json.includes('unit-test-key-not-real'), false);
  const res = await client.interpretAssessment(sampleAssessment());
  assert.equal(res.ok, true);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, 'https://api.groq.com/openai/v1/chat/completions');
  assert.equal(requests[0].method, 'POST');
  assert.equal(requests[0].headers.Authorization, 'Bearer unit-test-key-not-real');
  assert.equal(requests[0].body.model, '/custom/dynamic-model-v2', 'model must come from GROQ_MODEL');
  assert.equal(requests[0].body.stream, false);
  assert.deepEqual(requests[0].body.response_format, { type: 'json_object' });
  assert.match(requests[0].body.messages[0].content, /untrusted/i);
  assert.match(requests[0].body.messages[1].content, /WEB-HDR-CSP-MISSING:root/);
  assert.equal(res.interpretation.provider, 'groq');
  assert.equal(res.interpretation.usedGroq, true);
  assert.equal(res.interpretation.model, '/custom/dynamic-model-v2');
  assert.equal(res.interpretation.summary, 'Technical summary');
  assert.equal(res.interpretation.priorities.length, 1);
  assert.equal(res.interpretation.priorities[0].findingId, 'WEB-HDR-CSP-MISSING:root');
  assert.equal(res.interpretation.correlations.length, 1);
  assert.deepEqual(res.interpretation.correlations[0].findingIds, ['WEB-HDR-CSP-MISSING:root']);
  assert.equal(res.interpretation.caveats.length, 1);
  assert.equal('unexpectedExtraField' in res.interpretation, false);

  const ans = await client.answerQuestion({ assessment: sampleAssessment(), question: 'What are the most serious weaknesses?' });
  assert.equal(ans.ok, false); // our fake returns interpretation-shaped JSON, not answer-shaped JSON -> validated and rejected
  assert.equal(ans.errorCode, 'invalid-schema');
});

test('Groq answer validation keeps only real cited finding IDs and enforces schema', async () => {
  const cfg = enabledConfig();
  let mode = 'good';
  const client = createGroqClient(cfg, {
    fetchImpl: async () => {
      if (mode === 'good') {
        return groqResponse({ answer: 'The missing CSP is the most serious issue.', citedFindingIds: ['WEB-HDR-CSP-MISSING:root', 'FAKE-ID'], followUps: ['How do I fix it?', '', 'Why does it matter?'], caveat: 'Potential items require confirmation.' });
      }
      if (mode === 'nofields') return groqResponse({ notAnswer: true });
      return groqResponse('this is not json at all');
    },
  });
  const good = await client.answerQuestion({ assessment: sampleAssessment(), question: 'What are the most serious weaknesses?' });
  assert.equal(good.ok, true);
  assert.equal(good.answer.answer, 'The missing CSP is the most serious issue.');
  assert.deepEqual(good.answer.citedFindingIds, ['WEB-HDR-CSP-MISSING:root']);
  assert.deepEqual(good.answer.followUps, ['How do I fix it?', 'Why does it matter?']);
  assert.equal(good.answer.caveat, 'Potential items require confirmation.');
  mode = 'nofields';
  const badSchema = await client.answerQuestion({ assessment: sampleAssessment(), question: 'Explain.' });
  assert.equal(badSchema.ok, false);
  assert.equal(badSchema.errorCode, 'invalid-schema');
  mode = 'notjson';
  const badJson = await client.answerQuestion({ assessment: sampleAssessment(), question: 'Explain.' });
  assert.equal(badJson.ok, false);
  assert.equal(badJson.errorCode, 'invalid-json');
});

test('Groq handles auth failure, rate limits, server errors and timeouts gracefully with bounded retries', async () => {
  const cfg = enabledConfig({ GROQ_TIMEOUT_MS: '1500' });
  // 401: no retry
  let calls = 0;
  const authClient = createGroqClient(cfg, { fetchImpl: async () => { calls += 1; return jsonResponse({ error: { message: 'bad key' } }, 401); } });
  const auth = await authClient.interpretAssessment(sampleAssessment());
  assert.equal(auth.ok, false);
  assert.equal(auth.errorCode, 'auth');
  assert.equal(calls, 1);
  assert.equal(JSON.stringify(auth).includes('unit-test-key-not-real'), false);

  // 429 then success: one retry
  calls = 0;
  const rateClient = createGroqClient(cfg, { fetchImpl: async () => { calls += 1; if (calls === 1) return jsonResponse({ error: { message: 'rate limited' } }, 429); return groqResponse({ summary: 'ok', executiveSummary: 'ok', plainLanguage: 'ok', priorities: [], correlations: [], caveats: [] }); } });
  const rate = await rateClient.interpretAssessment(sampleAssessment());
  assert.equal(rate.ok, true);
  assert.equal(calls, 2);

  // 500 twice -> server error after 2 attempts
  calls = 0;
  const serverClient = createGroqClient(cfg, { fetchImpl: async () => { calls += 1; return jsonResponse({ error: 'boom' }, 500); } });
  const srv = await serverClient.interpretAssessment(sampleAssessment());
  assert.equal(srv.ok, false);
  assert.equal(srv.errorCode, 'server');
  assert.equal(calls, 2);

  // Timeout/abort twice -> timeout error after 2 attempts
  calls = 0;
  const timeoutClient = createGroqClient(cfg, { fetchImpl: async () => { calls += 1; const e = new Error('aborted'); e.name = 'AbortError'; throw e; } });
  const timeout = await timeoutClient.interpretAssessment(sampleAssessment());
  assert.equal(timeout.ok, false);
  assert.equal(timeout.errorCode, 'timeout');
  assert.equal(calls, 2);
});

test('Website intelligence service falls back to deterministic local reasoning when Groq is disabled or failing', async () => {
  const disabledCfg = buildConfig({ ...BASE_ENV, NEXA_GROQ_ENABLED: 'false' });
  let calls = 0;
  const disabled = createWebsiteIntelligence({ config: disabledCfg, fetchImpl: async () => { calls += 1; throw new Error('must not call'); } });
  const interp = await disabled.interpret(sampleAssessment());
  assert.equal(interp.usedGroq, false);
  assert.equal(interp.provider, 'local-fallback');
  assert.match(interp.fallbackReason, /disabled/i);
  assert.ok(interp.priorities.length >= 1);
  const ans = await disabled.answer({ assessment: sampleAssessment(), question: 'What are the most serious weaknesses?' });
  assert.equal(ans.usedGroq, false);
  assert.ok(ans.citedFindingIds.includes('WEB-HDR-CSP-MISSING:root'));
  assert.equal(calls, 0);
  assert.equal(JSON.stringify(interp).includes('unit-test-key-not-real'), false);

  // Enabled provider but 401 -> local fallback, findings untouched
  const enabledCfg = enabledConfig();
  const failing = createWebsiteIntelligence({ config: enabledCfg, fetchImpl: async () => jsonResponse({ error: 'nope' }, 401) });
  const fallback = await failing.interpret(sampleAssessment());
  assert.equal(fallback.usedGroq, false);
  assert.equal(fallback.provider, 'local-fallback');
  assert.match(fallback.fallbackReason, /auth/i);
  assert.ok(fallback.summary.length > 20);
});

test('Groq-assisted interpretation works through the website intelligence service when enabled', async () => {
  const cfg = enabledConfig({ GROQ_MODEL: 'openai/gpt-oss-120b' });
  let lastBody = null;
  const enabled = createWebsiteIntelligence({
    config: cfg,
    fetchImpl: async (url, opts) => {
      lastBody = JSON.parse(opts.body);
      const userMsg = lastBody.messages[1].content;
      if (/Answer the user's question/.test(userMsg)) {
        return groqResponse({ answer: 'Groq thinks the missing CSP is the top priority.', citedFindingIds: ['WEB-HDR-CSP-MISSING:root', 'FAKE'], followUps: ['How do I fix the CSP?'], caveat: 'Groq caveat.' });
      }
      return groqResponse({ summary: 'Groq summary', executiveSummary: 'Groq executive summary', plainLanguage: 'Groq plain language', priorities: [{ findingId: 'WEB-HDR-CSP-MISSING:root', whyFirst: 'Highest risk.', remediation: 'Add CSP.' }], correlations: [], caveats: ['Groq caveat'] });
    },
  });
  const interp = await enabled.interpret(sampleAssessment());
  assert.equal(interp.usedGroq, true);
  assert.equal(interp.provider, 'groq');
  assert.equal(interp.model, 'openai/gpt-oss-120b');
  assert.equal(interp.summary, 'Groq summary');
  const ans = await enabled.answer({ assessment: sampleAssessment(), question: 'Why is the missing CSP dangerous?' });
  assert.equal(ans.usedGroq, true);
  assert.deepEqual(ans.citedFindingIds, ['WEB-HDR-CSP-MISSING:root']);
  assert.match(ans.answer, /missing CSP/i);
  // Evidence negotiated with the model contains scanner findings but no auth header
  assert.ok(lastBody && lastBody.model === 'openai/gpt-oss-120b');
  assert.equal(JSON.stringify(lastBody).includes('unit-test-key-not-real'), false);
  // local builder is available independently
  const local = buildLocalInterpretation(sampleAssessment());
  assert.equal(local.usedGroq, false);
  assert.ok(local.priorities.length >= 1);
});

// ---------------------------------------------------------------------------
// API integration: public guard, redirect safety, cancellation, comparison
// ---------------------------------------------------------------------------
async function startApp({ env = {}, resolver, fetchImpl } = {}) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexa-ws2-'));
  const store = createStore({ dataDir });
  const config = buildConfig({ ...BASE_ENV, ...env });
  const server = createNexaServer({ store, config, enableStatic: false, resolver, fetchImpl });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  async function req(method, p, { body, session = 'ws2' } = {}) {
    const headers = { 'x-nexa-session': session };
    if (body !== undefined) headers['content-type'] = 'application/json';
    const res = await fetch(base + p, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = null;
    }
    return { status: res.status, data, text };
  }
  return {
    base,
    store,
    req,
    close: async () => {
      await new Promise((r) => server.close(r));
      fs.rmSync(dataDir, { recursive: true, force: true });
    },
  };
}

async function poll(app, id, session, timeoutMs = 25000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const r = await app.req('GET', `/api/website-lab/assessments/${encodeURIComponent(id)}`, { session });
    if (r.status === 200 && ['completed', 'failed', 'cancelled'].includes(r.data.assessment.status)) return r.data.assessment;
    await new Promise((res) => setTimeout(res, 100));
  }
  throw new Error('Timed out waiting for assessment');
}

test('public mode API blocks private/loopback targets, DNS-resolved private answers and disallowed schemes/ports', async () => {
  const app = await startApp({ env: { NEXA_WEBSITE_LAB_LOCAL_MODE: 'false' } });
  try {
    for (const [url, status] of [
      ['http://127.0.0.1:8899/', 403],
      ['http://localhost/', 403],
      ['http://10.0.0.5/', 403],
      ['http://169.254.169.254/latest/meta-data/', 403],
      ['http://192.168.1.1/', 403],
      ['https://example.org:8443/', 403],
      ['file:///etc/passwd', 400],
      ['ftp://example.org/', 400],
      ['https://user:pass@example.org/', 400],
    ]) {
      const r = await app.req('POST', '/api/website-lab/assessments', { body: { url, authorisationConfirmed: true } });
      assert.equal(r.status, status, `expected ${status} for ${url}; got ${r.status} ${r.text?.slice(0, 100)}`);
    }
    const noAuth = await app.req('POST', '/api/website-lab/assessments', { body: { url: 'https://example.org/' } });
    assert.equal(noAuth.status, 400);
  } finally {
    await app.close();
  }

  // Domain resolving to private range is rejected by DNS preflight
  const resolver = { lookup: async () => [{ address: '10.0.0.7', family: 4 }] };
  const app2 = await startApp({ env: { NEXA_WEBSITE_LAB_LOCAL_MODE: 'false' }, resolver });
  try {
    const r = await app2.req('POST', '/api/website-lab/assessments', { body: { url: 'https://looks-public.example/', authorisationConfirmed: true } });
    assert.equal(r.status, 403);
    assert.match(r.data.error, /non-public|blocked|SSRF/i);
  } finally {
    await app2.close();
  }
});

test('redirect to a blocked destination is recorded and never followed', async () => {
  let rootRequests = 0;
  const requestedPaths = [];
  const server = http.createServer((req, res) => {
    requestedPaths.push(req.url);
    if (req.url === '/') {
      rootRequests += 1;
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/', 'Content-Type': 'text/plain' });
      res.end('redirect');
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const app = await startApp({ env: { NEXA_WEBSITE_LAB_LOCAL_MODE: 'true', NEXA_WEBSITE_LAB_PORTS: String(port) } });
  try {
    const created = await app.req('POST', '/api/website-lab/assessments', { body: { url: `http://127.0.0.1:${port}/`, authorisationConfirmed: true } });
    assert.equal(created.status, 202);
    const a = await poll(app, created.data.assessment.id, 'ws2', 20000);
    assert.equal(a.status, 'completed');
    const blocked = a.findings.find((f) => f.ruleId === 'WEB-REDIRECT-BLOCKED');
    assert.ok(blocked, 'blocked redirect finding expected');
    assert.equal(blocked.verification, 'CONFIRMED');
    assert.match(blocked.evidenceSummary, /169\.254\.169\.254|blocked/i);
    assert.ok(a.redirects.some((r) => r.blocked === true));
    assert.equal(rootRequests, 1);
    assert.equal(requestedPaths.some((p) => /meta-data|169\.254/.test(p)), false, 'blocked redirect destination must never be requested from this origin');
  } finally {
    await app.close();
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
  }
});

test('running assessments are single-flight per session and can be cancelled, producing partial results without a score', async () => {
  const sockets = new Set();
  const server = http.createServer((req, res) => {
    if (req.url === '/') {
      const timer = setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end('<html><head><title>Slow Lab</title></head><body>slow</body></html>');
        }
      }, 1500);
      res.on('close', () => clearTimeout(timer));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
  });
  server.on('connection', (s) => {
    sockets.add(s);
    s.on('close', () => sockets.delete(s));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const app = await startApp({ env: { NEXA_WEBSITE_LAB_LOCAL_MODE: 'true', NEXA_WEBSITE_LAB_PORTS: String(port) } });
  try {
    const created = await app.req('POST', '/api/website-lab/assessments', { body: { url: `http://127.0.0.1:${port}/`, authorisationConfirmed: true }, session: 'cancel-session' });
    assert.equal(created.status, 202);
    const id = created.data.assessment.id;
    const second = await app.req('POST', '/api/website-lab/assessments', { body: { url: `http://127.0.0.1:${port}/`, authorisationConfirmed: true }, session: 'cancel-session' });
    assert.equal(second.status, 409);
    await new Promise((r) => setTimeout(r, 250));
    const cancel = await app.req('POST', `/api/website-lab/assessments/${id}/cancel`, { body: {}, session: 'cancel-session' });
    assert.equal(cancel.status, 202);
    const started = Date.now();
    const a = await poll(app, id, 'cancel-session', 4000);
    assert.ok(Date.now() - started < 1400, 'cancellation should stop the in-flight request promptly');
    assert.equal(a.status, 'cancelled');
    assert.equal(a.score, null);
    assert.equal(a.error.code, 'CANCELLED');
    assert.equal(a.coverage.percent < 100, true);
    assert.ok(a.checks.some((c) => c.status === 'not-tested' && /cancel/i.test(c.detail)));
    // Cancel on a terminal assessment is rejected; delete is allowed
    const cancelAgain = await app.req('POST', `/api/website-lab/assessments/${id}/cancel`, { body: {}, session: 'cancel-session' });
    assert.equal(cancelAgain.status, 409);
    const report = await app.req('GET', `/api/website-lab/assessments/${id}/report?format=pdf`, { session: 'cancel-session' });
    assert.equal(report.status, 409);
    const del = await app.req('DELETE', `/api/website-lab/assessments/${id}`, { session: 'cancel-session' });
    assert.equal(del.status, 200);
    const hist = await app.req('GET', '/api/website-lab/assessments', { session: 'cancel-session' });
    assert.equal(hist.data.assessments.length, 0);
  } finally {
    await app.close();
    for (const s of sockets) s.destroy();
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
  }
});

test('repeat assessments compare results, detect resolved findings and score change', async () => {
  let hardened = false;
  const server = http.createServer((req, res) => {
    const base = { 'Content-Type': 'text/html; charset=utf-8' };
    if (hardened) base['X-Content-Type-Options'] = 'nosniff';
    if (req.url === '/') {
      res.writeHead(200, base);
      res.end('<!doctype html><html><head><title>Toggle Lab</title></head><body>Toggle lab</body></html>');
      return;
    }
    const notFound = { 'Content-Type': 'text/plain; charset=utf-8', ...(hardened ? { 'X-Content-Type-Options': 'nosniff' } : {}) };
    res.writeHead(404, notFound);
    res.end('not found');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const app = await startApp({ env: { NEXA_WEBSITE_LAB_LOCAL_MODE: 'true', NEXA_WEBSITE_LAB_PORTS: String(port) } });
  try {
    const first = await app.req('POST', '/api/website-lab/assessments', { body: { url: `http://127.0.0.1:${port}/`, authorisationConfirmed: true }, session: 'cmp' });
    const a1 = await poll(app, first.data.assessment.id, 'cmp', 20000);
    assert.equal(a1.status, 'completed');
    assert.ok(a1.findings.some((f) => f.ruleId === 'WEB-HDR-XCTO-MISSING'));
    assert.equal(a1.comparison, null);

    hardened = true;
    const second = await app.req('POST', '/api/website-lab/assessments', { body: { url: `http://127.0.0.1:${port}/`, authorisationConfirmed: true }, session: 'cmp' });
    const a2 = await poll(app, second.data.assessment.id, 'cmp', 20000);
    assert.equal(a2.status, 'completed');
    assert.equal(a2.findings.some((f) => f.ruleId === 'WEB-HDR-XCTO-MISSING'), false);
    assert.ok(a2.comparison, 'second assessment should include a comparison');
    assert.equal(a2.comparison.previousId, a1.id);
    assert.equal(a2.comparison.previousReference, a1.reference);
    assert.equal(a2.comparison.currentId, a2.id);
    assert.ok(a2.comparison.scoreDelta > 0, `expected score improvement, got ${a2.score.value} vs ${a1.score.value}`);
    assert.ok(a2.comparison.resolvedFindings.some((f) => f.ruleId === 'WEB-HDR-XCTO-MISSING'));
    assert.ok(a2.comparison.persistingFindings.some((f) => f.ruleId === 'WEB-HDR-CSP-MISSING'));
    assert.ok(a2.comparison.sameTarget);
    // API compare endpoint (explicit)
    const cmp = await app.req('GET', `/api/website-lab/compare?a=${encodeURIComponent(a2.id)}&b=${encodeURIComponent(a1.id)}`, { session: 'cmp' });
    assert.equal(cmp.status, 200);
    assert.equal(cmp.data.scoreDelta, a2.comparison.scoreDelta);
    assert.equal(cmp.data.resolvedFindings.length, a2.comparison.resolvedFindings.length);
    assert.equal((await app.req('GET', `/api/website-lab/compare?a=${a2.id}&b=${a2.id}`, { session: 'cmp' })).status, 400);
    assert.equal((await app.req('GET', `/api/website-lab/compare?a=${a2.id}&b=${a1.id}`, { session: 'other-session' })).status, 404);
    // Middle question uses real comparison
    const ask = await app.req('POST', `/api/website-lab/assessments/${a2.id}/ask`, { body: { question: 'What changed since the previous assessment?' }, session: 'cmp' });
    assert.equal(ask.status, 200);
    assert.match(ask.data.answer, /previous assessment/i);
    assert.match(ask.data.answer, new RegExp(String(a2.comparison.scoreDelta)));
  } finally {
    await app.close();
    server.closeAllConnections?.();
    await new Promise((r) => server.close(r));
  }
});

// ---------------------------------------------------------------------------
// Unified brain + Groq integration through API
// ---------------------------------------------------------------------------
test('NEXA brain routes website follow-ups, uses Groq only for interpretation, and falls back to local reasoning when disabled', async () => {
  const app = await startApp({ env: { NEXA_WEBSITE_LAB_LOCAL_MODE: 'true', NEXA_WEBSITE_LAB_PORTS: `${labTargets.httpPort},${labTargets.httpsPort}`, NEXA_GROQ_ENABLED: 'false' } });
  try {
    // No assessment yet -> clarify instead of inventing
    const before = await app.req('POST', '/api/brain/chat', { body: { message: 'What are the most serious weaknesses?', audience: 'plain' }, session: 'brain-ws' });
    assert.equal(before.status, 200);
    assert.equal(before.data.intent, 'website_explain');
    assert.match(before.data.reply, /don't have a completed website assessment|Website Security Lab/i);
    assert.equal(before.data.modelConnected, false);
    assert.equal(before.data.toolsUsed.length, 0);
    assert.equal(before.data.stages.length, 7);

    // Real assessment, Groq disabled
    const created = await app.req('POST', '/api/website-lab/assessments', { body: { url: labTargets.httpUrl, authorisationConfirmed: true }, session: 'brain-ws' });
    const a = await poll(app, created.data.assessment.id, 'brain-ws', 30000);
    assert.equal(a.status, 'completed');

    const chat = await app.req('POST', '/api/brain/chat', { body: { message: 'Which security issues should I fix first?', audience: 'technical' }, session: 'brain-ws' });
    assert.equal(chat.status, 200);
    assert.equal(chat.data.intent, 'website_explain');
    assert.equal(chat.data.modelConnected, false);
    assert.equal(chat.data.toolsUsed[0].name, 'localWebsiteInterpretation');
    assert.equal(chat.data.interpretationProvider.provider, 'local-deterministic');
    assert.match(chat.data.reply, /Deterministic local interpretation/i);
    assert.match(chat.data.reply, /WEB-HDR|Content-Security-Policy|Cookie|cookie|Transport|HTTP/i);
    assert.ok(chat.data.artifactsUsed.some((x) => x.kind === 'website'));
    assert.ok(chat.data.grounding.some((g) => g.type === 'artifact' && g.id === a.id));
    assert.equal(chat.data.stages.length, 7);
    assert.ok(chat.data.stages.every((s) => s.status !== 'skipped'));

    const brainAskPlain = await app.req('POST', '/api/brain/chat', { body: { message: 'Explain this report in simple language', audience: 'plain' }, session: 'brain-ws' });
    assert.equal(brainAskPlain.data.intent, 'website_explain');
    assert.match(brainAskPlain.data.reply, /plain|In plain terms|simple/i);
  } finally {
    await app.close();
  }
});

test('Groq-enabled API interprets real scanner evidence, returns validated citations and never lets the model alter findings or contact targets', async () => {
  let validFindingId = null;
  const groqCalls = [];
  const cfg = buildConfig({ ...BASE_ENV, NEXA_WEBSITE_LAB_LOCAL_MODE: 'true', NEXA_WEBSITE_LAB_PORTS: `${labTargets.httpPort},${labTargets.httpsPort}`, NEXA_GROQ_ENABLED: 'true', GROQ_MODEL: 'openai/gpt-oss-120b' });
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexa-ws-groq-'));
  const store = createStore({ dataDir });
  const fakeFetch = async (url, opts) => {
    const target = String(url);
    if (!target.startsWith('https://api.groq.com/openai/v1/chat/completions')) {
      throw new Error(`Unexpected outbound fetch during test: ${target}`);
    }
    const body = JSON.parse(opts.body);
    groqCalls.push({ url: target, body, headers: opts.headers });
    const user = body.messages[1].content;
    if (/Answer the user's question/.test(user)) {
      return groqResponse({ answer: 'Groq says: fix the confirmed headers and review the version-based leads.', citedFindingIds: [validFindingId, 'DOES-NOT-EXIST'], followUps: ['What changed since the previous assessment?'], caveat: 'Groq caveat: verify potential findings.' });
    }
    return groqResponse({ summary: 'Groq technical summary from evidence.', executiveSummary: 'Groq executive summary from evidence.', plainLanguage: 'Groq plain explanation.', priorities: [{ findingId: validFindingId, whyFirst: 'Top weighted scanner finding.', remediation: 'Apply the scanner remediation.' }, { findingId: 'FAKE', whyFirst: 'drop me', remediation: 'none' }], correlations: [{ findingIds: [validFindingId, 'FAKE'], insight: 'Correlated with an invented ID should be filtered.' }], caveats: ['Evidence-only interpretation.'] });
  };
  const server = createNexaServer({ store, config: cfg, enableStatic: false, fetchImpl: fakeFetch });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const req = async (method, p, body, session = 'groq-api') => {
    const headers = { 'x-nexa-session': session };
    if (body !== undefined) headers['content-type'] = 'application/json';
    const res = await fetch(base + p, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = null; }
    return { status: res.status, data, text };
  };
  try {
    assert.equal((await req('GET', '/api/website-lab/config')).data.groq.ready, true);
    assert.equal(JSON.stringify((await req('GET', '/api/website-lab/config')).data).includes('unit-test-key-not-real'), false);
    const created = await req('POST', '/api/website-lab/assessments', { url: labTargets.httpUrl, authorisationConfirmed: true });
    assert.equal(created.status, 202);
    const id = created.data.assessment.id;
    let a = null;
    for (let i = 0; i < 200; i++) {
      await new Promise((r) => setTimeout(r, 100));
      const r = await req('GET', `/api/website-lab/assessments/${id}`);
      a = r.data.assessment;
      if (['completed', 'failed'].includes(a.status)) break;
    }
    assert.equal(a.status, 'completed');
    assert.equal(groqCalls.length, 0, 'scanner must run independently without calling Groq');
    const beforeJson = JSON.stringify({ findings: a.findings, score: a.score, coverage: a.coverage });
    validFindingId = a.findings[0].id;

    const interp = await req('POST', `/api/website-lab/assessments/${id}/interpret`, {});
    assert.equal(interp.status, 200);
    assert.equal(interp.data.interpretation.usedGroq, true);
    assert.equal(interp.data.interpretation.provider, 'groq');
    assert.equal(interp.data.interpretation.model, 'openai/gpt-oss-120b');
    assert.equal(interp.data.interpretation.summary, 'Groq technical summary from evidence.');
    assert.equal(interp.data.interpretation.priorities.length, 1);
    assert.equal(interp.data.interpretation.priorities[0].findingId, validFindingId);
    assert.deepEqual(interp.data.interpretation.correlations[0].findingIds, [validFindingId]);
    assert.equal(groqCalls.length, 1);
    const sentPrompt = groqCalls[0].body.messages[1].content;
    assert.match(sentPrompt, /Content-Security-Policy|WEB-HDR-CSP-MISSING|HTTP/);
    assert.equal(sentPrompt.includes('lab-demo-session-7f3a9c'), false, 'cookie values must not be sent to the model');
    assert.equal(JSON.stringify(groqCalls[0].body).includes('unit-test-key-not-real'), false);

    const ans = await req('POST', `/api/website-lab/assessments/${id}/ask`, { question: 'What are the most serious weaknesses?' });
    assert.equal(ans.status, 200);
    assert.equal(ans.data.usedGroq, true);
    assert.deepEqual(ans.data.citedFindingIds, [validFindingId]);
    assert.match(ans.data.answer, /Groq says/);
    assert.equal(groqCalls.length, 2);

    // Unified brain: same assessment artifact, Groq answer; findings and score unchanged
    const brain = await req('POST', '/api/brain/chat', { message: 'What are the most serious weaknesses?', audience: 'technical' });
    assert.equal(brain.status, 200);
    assert.equal(brain.data.intent, 'website_explain');
    assert.equal(brain.data.modelConnected, true);
    assert.equal(brain.data.toolsUsed[0].name, 'groqInterpretation');
    assert.match(brain.data.toolsUsed[0].engine, /Groq/);
    assert.match(brain.data.reply, /Groq-assisted interpretation/i);
    assert.match(brain.data.reply, /Groq says: fix the confirmed headers/);
    assert.ok(brain.data.artifactsUsed.some((x) => x.kind === 'website'));
    assert.equal(groqCalls.length, 3);

    const after = await req('GET', `/api/website-lab/assessments/${id}`);
    const afterJson = JSON.stringify({ findings: after.data.assessment.findings, score: after.data.assessment.score, coverage: after.data.assessment.coverage });
    assert.equal(afterJson, beforeJson, 'Groq interpretation must never alter scanner findings, score or coverage');
    assert.equal(after.data.assessment.interpretation.usedGroq, true);
    assert.equal(after.data.assessment.interpretation.provider, 'groq');
    // No report or stored record contains the API key
    const report = await req('GET', `/api/website-lab/assessments/${id}/report?format=json`);
    assert.equal(report.text.includes('unit-test-key-not-real'), false);
    assert.equal(report.data.assessment.interpretation.model, 'openai/gpt-oss-120b');
    assert.equal(groqCalls.every((c) => c.headers.Authorization === 'Bearer unit-test-key-not-real'), true);
  } finally {
    await new Promise((r) => server.close(r));
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('brain web answers stay deterministic when there is no website artifact and never claim a scan occurred', async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexa-brain-ws-'));
  const store = createStore({ dataDir });
  try {
    const reply = await handleBrainChat({ message: 'What are the most serious weaknesses?', sessionId: 'no-artifact', store });
    assert.equal(reply.intent, 'website_explain');
    assert.equal(reply.modelConnected, false);
    assert.equal(reply.toolsUsed.length, 0);
    assert.match(reply.reply, /don't have a completed website assessment/i);
    assert.equal(reply.grounding.length, 0);
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
