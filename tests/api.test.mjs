import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createNexaServer } from '../server/app.mjs';
import { createStore } from '../server/store.mjs';
import { scanLab } from '../server/engine/labScanner.mjs';

let server;
let baseUrl;
let tmpDir;
let store;

async function req(method, p, { body, session = 'api-test', rawBody, headers = {} } = {}) {
  const h = { ...headers };
  if (session) h['x-nexa-session'] = session;
  if (body !== undefined) h['content-type'] = 'application/json';
  const res = await fetch(baseUrl + p, { method, headers: h, body: rawBody !== undefined ? rawBody : body !== undefined ? JSON.stringify(body) : undefined });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  return { status: res.status, data, headers: res.headers };
}

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexa-api-test-'));
  store = createStore({ dataDir: tmpDir });
  server = createNexaServer({ store, enableStatic: false });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('health and capability registry describe the actual local setup', async () => {
  const health = await req('GET', '/api/health');
  assert.equal(health.status, 200);
  assert.equal(health.data.ok, true);
  assert.equal(health.data.modelConnected, false);
  assert.equal(health.data.tooling.externalScannerUsed, false);
  assert.match(health.data.tooling.builtInRuleEngine, /NEXA built-in rule engine/);
  assert.ok(health.data.storage.knowledgeEntries >= 20);

  const caps = await req('GET', '/api/capabilities');
  assert.equal(caps.status, 200);
  assert.ok(caps.data.capabilities.length >= 14);
  assert.ok(caps.data.engines.code && caps.data.engines.forensics && caps.data.engines.research);
  assert.match(caps.data.aiDisclosure, /No external LLM/i);
});

test('samples endpoints provide the synthetic inputs', async () => {
  const code = await req('GET', '/api/samples/code');
  assert.equal(code.data.samples.length, 3);
  assert.ok(code.data.samples.every((s) => s.files.length > 0));
  const net = await req('GET', '/api/samples/network');
  assert.equal(net.data.samples.length, 2);
  const lab = await req('GET', '/api/samples/lab');
  assert.equal(lab.data.variants.length, 2);
  assert.match(lab.data.safety.allowedHost, /127\.0\.0\.1/);
  const forensics = await req('GET', '/api/samples/forensics');
  assert.equal(forensics.data.samples.length, 4);
  const threat = await req('GET', '/api/threat/dataset');
  assert.equal(threat.data.meta.synthetic, true);
  assert.ok(threat.data.indicators.length >= 5);
});

test('code analysis API analyses sample files, stores a session artifact and supports uploads', async () => {
  const res = await req('POST', '/api/analyze/code', { body: { sampleId: 'vulnerable-flask' }, session: 'api-code' });
  assert.equal(res.status, 200);
  assert.ok(res.data.findings.length >= 20);
  assert.ok(res.data.artifactId);
  assert.equal(res.data.summary.analysisTool, 'NEXA built-in rule engine');

  const mem = await req('GET', '/api/memory/overview', { session: 'api-code' });
  assert.equal(mem.data.sessionArtifacts.length, 1);
  assert.equal(mem.data.sessionArtifacts[0].kind, 'code');

  const upload = await req('POST', '/api/analyze/code', { body: { files: [{ name: 'demo.py', content: 'API_KEY = "sk_live_hardcoded_demo_key"\n' }] }, session: 'api-code' });
  assert.equal(upload.status, 200);
  assert.equal(upload.data.findings.length, 1);
  assert.equal(upload.data.findings[0].ruleId, 'PY-HARDCODED-SECRET');
  assert.equal(upload.data.findings[0].line, 1);

  const hardened = await req('POST', '/api/analyze/code', { body: { sampleId: 'hardened-reference' }, session: 'api-hardened' });
  assert.equal(hardened.data.findings.length, 0);

  const missing = await req('POST', '/api/analyze/code', { body: { files: [] } });
  assert.equal(missing.status, 400);
  const bad = await req('POST', '/api/analyze/code', { body: { sampleId: 'does-not-exist' } });
  assert.equal(bad.status, 404);
});

test('lab assessment runs only against loopback lab targets and compares vulnerable vs hardened', async () => {
  const vuln = await req('POST', '/api/analyze/lab', { body: { target: 'vuln' }, session: 'api-lab' });
  assert.equal(vuln.status, 200);
  assert.ok(vuln.data.findings.length >= 10);
  assert.equal(vuln.data.target.loopbackOnly, true);
  assert.ok(vuln.data.checks.some((c) => c.id === 'SEC-CSP' && c.status === 'fail'));
  assert.ok(vuln.data.checks.some((c) => c.id === 'SEC-COOKIE-session' && c.status === 'fail'));
  assert.ok(vuln.data.findings.some((f) => f.ruleId === 'LAB-ENV-EXPOSED' && /HTTP 200/.test(f.snippet)));
  assert.ok(vuln.data.findings.some((f) => f.category === 'Vulnerable dependency'));

  const hardened = await req('POST', '/api/analyze/lab', { body: { target: 'hardened' }, session: 'api-lab' });
  assert.equal(hardened.status, 200);
  assert.equal(hardened.data.findings.length, 0);
  assert.ok(hardened.data.checks.filter((c) => c.status === 'pass').length >= 10);
  assert.equal(hardened.data.summary.checksFailed, 0);

  // Safety boundary at the engine level
  await assert.rejects(() => scanLab({ baseUrl: 'http://example.org', variant: 'vuln' }), /loopback/i);

  const mem = await req('GET', '/api/memory/overview', { session: 'api-lab' });
  assert.equal(mem.data.sessionArtifacts.filter((a) => a.kind === 'lab').length, 2);
});

test('network review API returns checks and findings for vulnerable configs and none for hardened', async () => {
  const vuln = await req('POST', '/api/analyze/network', { body: { sampleId: 'network-vulnerable' }, session: 'api-net' });
  assert.equal(vuln.status, 200);
  assert.ok(vuln.data.findings.length >= 20);
  assert.ok(vuln.data.checks.some((c) => c.id === 'FW-DEFAULT-DENY' && c.status === 'fail'));
  const hardened = await req('POST', '/api/analyze/network', { body: { sampleId: 'network-hardened' }, session: 'api-net' });
  assert.equal(hardened.data.findings.length, 0);
  assert.equal(hardened.data.summary.checksFailed, 0);
  const upload = await req('POST', '/api/analyze/network', {
    body: { files: [{ name: 'sshd_config', content: 'PermitRootLogin yes\nPasswordAuthentication yes\n' }] },
    session: 'api-net',
  });
  assert.equal(upload.status, 200);
  assert.ok(upload.data.findings.some((f) => f.ruleId === 'SSH-ROOT-LOGIN-YES'));
});

test('forensics API hashes, stores custody and returns timeline/findings', async () => {
  const res = await req('POST', '/api/forensics/analyze', { body: { sampleId: 'sample-auth-log', caseId: 'CASE-API-01', examiner: 'API Test' }, session: 'api-for' });
  assert.equal(res.status, 200);
  assert.equal(res.data.timeline.length, 16);
  assert.ok(res.data.findings.some((f) => f.ruleId === 'FOR-BRUTE-FORCE-SUCCESS'));
  assert.equal(res.data.custody.originalModified, false);
  const custody = await req('GET', '/api/forensics/custody');
  assert.ok(custody.data.records.some((r) => r.caseId === 'CASE-API-01'));

  // uploaded text evidence
  const upload = await req('POST', '/api/forensics/analyze', {
    body: { file: { name: 'custom.log', contentText: '2026-03-01T10:00:00Z host app[42]: something happened\n2026-03-01T10:00:05Z host app[42]: something else\n' }, examiner: 'API Test' },
    session: 'api-for',
  });
  assert.equal(upload.status, 200);
  assert.equal(upload.data.timeline.length, 2);

  const empty = await req('POST', '/api/forensics/analyze', { body: { file: { name: 'empty.txt', contentText: '' } } });
  assert.equal(empty.status, 400);
});

test('threat intel API returns indicators and a markdown report', async () => {
  const res = await req('POST', '/api/threat/analyze', { body: { text: 'hxxp://cdn-update-sync[.]example/payload[.]sh 203[.]0[.]113[.]45', live: false }, session: 'api-ti' });
  assert.equal(res.status, 200);
  assert.ok(res.data.indicators.length >= 3);
  assert.ok(res.data.summary.datasetMatches >= 2);
  assert.equal(typeof res.data.report.markdown, 'string');
  assert.ok(res.data.report.markdown.includes('## Confidence & scoring transparency'));
});

test('research workflow saves a report; reports and knowledge CRUD work', async () => {
  const research = await req('POST', '/api/research/run', { body: { question: 'Compare SAST and DAST' }, session: 'api-research' });
  assert.equal(research.status, 200);
  assert.ok(research.data.savedReportId);
  assert.equal(research.data.comparison.available, true);
  assert.ok(research.data.artifactId);

  const list = await req('GET', '/api/reports');
  assert.ok(list.data.reports.some((r) => r.id === research.data.savedReportId && r.kind === 'research'));
  const detail = await req('GET', `/api/reports/${research.data.savedReportId}`);
  assert.ok(detail.data.report.markdown.includes('Research Report'));

  const custom = await req('POST', '/api/reports', { body: { kind: 'threat', title: 'Custom test report', markdown: '# Hello', summary: 'test' } });
  assert.equal(custom.status, 201);
  const del = await req('DELETE', `/api/reports/${custom.data.report.id}`);
  assert.equal(del.status, 200);
  assert.equal((await req('DELETE', `/api/reports/${custom.data.report.id}`)).status, 404);

  const search = await req('GET', '/api/knowledge?q=ransomware');
  assert.ok(search.data.entries.length >= 1);
  assert.ok(search.data.entries[0].title.match(/ransomware/i));
  const add = await req('POST', '/api/knowledge', { body: { title: 'API test note', category: 'Research Notes', tags: ['test'], content: 'A local note about patch cadence and backup testing.', sourceName: 'Test' } });
  assert.equal(add.status, 201);
  assert.equal(add.data.entry.kind, 'user-note');
  const found = await req('GET', '/api/knowledge?q=patch%20cadence');
  assert.ok(found.data.entries.some((e) => e.id === add.data.entry.id));
  const delNote = await req('DELETE', `/api/knowledge/${add.data.entry.id}`);
  assert.equal(delNote.status, 200);
  const delCurated = await req('DELETE', '/api/knowledge/kb-owasp-top10');
  assert.equal(delCurated.status, 403);
});

test('incident API builds an approval-gated report from session artifacts and saves it', async () => {
  const res = await req('POST', '/api/incident/generate', {
    body: { title: 'Incident from API session evidence', notes: '2026-02-01T09:00:00Z Analyst observed suspicious activity.', analyst: 'API Test', manualFindings: [{ title: 'Suspicious outbound connection', severity: 'medium', detail: 'Host connected to an unusual destination.' }] },
    session: 'api-code',
  });
  assert.equal(res.status, 200);
  assert.ok(res.data.savedReportId);
  assert.equal(res.data.humanApproval.status, 'pending');
  assert.ok(res.data.containment.immediate.every((r) => r.requiresHumanApproval));
  const reports = await req('GET', '/api/reports?kind=incident');
  assert.ok(reports.data.reports.some((r) => r.id === res.data.savedReportId));

  const noEvidence = await req('POST', '/api/incident/generate', { body: { title: 'Nothing to ground', notes: '', findings: [] }, session: 'api-empty-session' });
  assert.equal(noEvidence.status, 400);
});

test('brain API runs grounded explanations, incident creation, lab scan and fact memory', async () => {
  // Explanation uses the stored artifact from the code analysis test (same session)
  const explain = await req('POST', '/api/brain/chat', { body: { message: 'Explain the SQL injection finding in my analysis', audience: 'technical' }, session: 'api-code' });
  assert.equal(explain.status, 200);
  assert.equal(explain.data.intent, 'artifact_explain');
  assert.equal(explain.data.stages.length, 7);
  assert.ok(explain.data.grounding.some((g) => g.type === 'artifact'));
  assert.match(explain.data.reply, /SQL injection/i);
  assert.equal(explain.data.modelConnected, false);

  const plain = await req('POST', '/api/brain/chat', { body: { message: 'Explain the findings in simple terms', audience: 'plain' }, session: 'api-code' });
  assert.equal(plain.data.audience, 'plain');
  assert.match(plain.data.reply, /plain terms|serious|issue/i);

  const inc = await req('POST', '/api/brain/chat', { body: { message: 'Generate an incident report from this analysis' }, session: 'api-code' });
  assert.equal(inc.status, 200);
  assert.equal(inc.data.toolsUsed[0].name, 'generateIncident');
  assert.ok(inc.data.savedReportId);

  const lab = await req('POST', '/api/brain/chat', { body: { message: 'Run the lab assessment' }, session: 'api-brain-lab' });
  assert.equal(lab.status, 200);
  assert.equal(lab.data.intent, 'lab_run');
  assert.equal(lab.data.toolsUsed[0].name, 'scanLab');
  assert.match(lab.data.reply, /loopback|127\.0\.0\.1/i);

  const fact = await req('POST', '/api/memory/facts', { body: { text: 'Our staging gateway is edge-gw-02', sessionId: 'api-code' } });
  assert.equal(fact.status, 201);
  const mem = await req('GET', '/api/memory/overview?sessionId=api-code');
  assert.ok(mem.data.facts.some((f) => /edge-gw-02/.test(f.text)));
  assert.ok(mem.data.sessionArtifacts.length >= 2);
  assert.ok(mem.data.persistent.savedReports >= 2);

  const recall = await req('POST', '/api/brain/chat', { body: { message: 'What do you remember in this session?' }, session: 'api-code' });
  assert.equal(recall.data.intent, 'memory_recall');
  assert.match(recall.data.reply, /edge-gw-02/);

  const bad = await req('POST', '/api/brain/chat', { body: { message: '' } });
  assert.equal(bad.status, 400);
});

test('API rejects malformed input cleanly and does not expose internal stack traces', async () => {
  const badJson = await req('POST', '/api/analyze/code', { rawBody: '{not valid json', headers: { 'content-type': 'application/json' } });
  assert.equal(badJson.status, 400);
  assert.equal(badJson.data.error, 'Invalid JSON body.');

  const unknown = await req('GET', '/api/does-not-exist');
  assert.equal(unknown.status, 404);
  assert.match(unknown.data.error, /Unknown API route/);

  const noFiles = await req('POST', '/api/analyze/code', { body: { files: [{ name: 'x.py', content: 'x' }, { name: 'y.py', content: 'y' }] } });
  assert.equal(noFiles.status, 200);
  assert.equal(noFiles.data.findings.length, 0);
});
