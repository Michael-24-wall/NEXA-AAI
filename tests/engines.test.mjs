import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { analyzeCode } from '../server/engine/codeAnalysis.mjs';
import { analyzeNetwork } from '../server/engine/networkAudit.mjs';
import { analyzeForensics } from '../server/engine/forensics.mjs';
import { analyzeThreatIntel, extractIndicators, refang, defang } from '../server/engine/threatIntel.mjs';
import { runResearch } from '../server/engine/research.mjs';
import { generateIncident } from '../server/engine/incident.mjs';
import { handleBrainChat, CAPABILITY_REGISTRY, AI_DISCLOSURE } from '../server/engine/brain.mjs';
import { scanLab } from '../server/engine/labScanner.mjs';
import { createStore } from '../server/store.mjs';
import { listCodeSamples } from '../server/data/codeSamples.mjs';
import { listNetworkSamples } from '../server/data/networkSamples.mjs';
import { listForensicsSamples } from '../server/data/forensicsSamples.mjs';
import { THREAT_DATASET_META } from '../server/data/threatDataset.mjs';

function tempStore() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexa-test-'));
  return { store: createStore({ dataDir: dir }), cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

// ---------------------------------------------------------------------------
// Code analysis
// ---------------------------------------------------------------------------
test('code analysis finds real evidence-backed issues in the vulnerable Flask sample', () => {
  const sample = listCodeSamples().find((s) => s.id === 'vulnerable-flask');
  assert.ok(sample, 'vulnerable-flask sample exists');
  const result = analyzeCode({ files: sample.files });
  assert.ok(result.findings.length >= 20, `expected many findings, got ${result.findings.length}`);
  const categories = new Set(result.findings.map((f) => f.category));
  for (const cat of ['Hardcoded credentials', 'SQL injection', 'Cross-site scripting (XSS)', 'Dangerous code execution', 'Weak cryptography', 'Security misconfiguration', 'Unsafe input handling']) {
    assert.ok(categories.has(cat), `expected category ${cat}`);
  }
  for (const f of result.findings) {
    assert.ok(f.file, 'finding has a file');
    assert.ok(f.title && f.category && f.severity, 'finding has core fields');
    assert.ok(typeof f.confidence === 'number' && f.confidence > 0 && f.confidence <= 1, 'confidence in range');
    assert.ok(f.remediation, 'finding carries remediation');
    if (f.type !== 'dependency') {
      assert.ok(Number.isInteger(f.line) && f.line >= 1, 'code finding has line number');
      assert.ok(f.snippet, 'code finding has evidence snippet');
    }
  }
  // Specific evidence: the SQLi line in app.py must be reported with its real line number
  const appLines = sample.files.find((f) => f.name === 'app.py').content.split(/\r?\n/);
  const sqli = result.findings.find((f) => f.ruleId === 'PY-SQLI');
  assert.ok(sqli, 'SQLi finding present');
  assert.match(appLines[sqli.line - 1], /execute\(f"SELECT/);
  const secrets = result.findings.filter((f) => f.ruleId === 'PY-HARDCODED-SECRET');
  assert.ok(secrets.length >= 3, 'hardcoded secrets detected');
  assert.ok(result.dependencies.advisories.some((a) => a.package === 'pyyaml'), 'PyYAML advisory matched');
  assert.equal(result.engine.name, 'NEXA built-in rule engine');
  assert.equal(result.summary.tooling.externalScannerUsed, false);
  assert.equal(result.reasoningMode, 'deterministic-rule-engine');
});

test('code analysis does not raise false positives on the hardened reference', () => {
  const sample = listCodeSamples().find((s) => s.id === 'hardened-reference');
  const result = analyzeCode({ files: sample.files });
  assert.equal(result.findings.length, 0, `expected zero findings, got: ${result.findings.map((f) => `${f.ruleId}:${f.file}:${f.line}`).join(', ')}`);
  assert.equal(result.summary.riskRating, 'Low');
  assert.equal(result.dependencies.advisories.length, 0);
});

test('code analysis detects vulnerable Express patterns and npm advisories', () => {
  const sample = listCodeSamples().find((s) => s.id === 'vulnerable-express');
  const result = analyzeCode({ files: sample.files });
  const ids = new Set(result.findings.map((f) => f.ruleId));
  for (const id of ['JS-HARDCODED-SECRET', 'JS-SQLI', 'JS-XSS-INNERHTML', 'JS-CHILD-PROCESS-EXEC', 'JS-PASSWORD-FAST-HASH', 'JS-JWT-INSECURE', 'JS-COOKIE-INSECURE-FLAGS', 'JS-CORS-PERMISSIVE', 'JS-PATH-TRAVERSAL', 'JS-SSRF', 'TLS-VERIFICATION-DISABLED', 'JS-NO-HELMET']) {
    assert.ok(ids.has(id), `expected ${id}`);
  }
  assert.ok(result.dependencies.advisories.some((a) => a.package === 'lodash'), 'lodash advisory');
  assert.ok(result.dependencies.advisories.some((a) => a.package === 'express'), 'express advisory');
});

test('code analysis handles uploaded arbitrary text safely and reports no fabricated findings', () => {
  const result = analyzeCode({ files: [{ name: 'notes.txt', content: 'Nothing sensitive here, just meeting notes.' }] });
  assert.equal(result.findings.length, 0);
  assert.equal(result.summary.filesScanned, 1);
});

// ---------------------------------------------------------------------------
// Network configuration review
// ---------------------------------------------------------------------------
test('network review finds configuration gaps in the vulnerable set and passes the hardened set', () => {
  const samples = listNetworkSamples();
  const vuln = analyzeNetwork({ files: samples.find((s) => s.id === 'network-vulnerable').files });
  assert.ok(vuln.findings.length >= 20, `expected many findings, got ${vuln.findings.length}`);
  const ruleIds = new Set(vuln.findings.map((f) => f.ruleId));
  for (const id of ['FW-DEFAULT-ALLOW', 'FW-EXPOSED-22', 'SSH-ROOT-LOGIN-YES', 'SSH-EMPTY-PASSWORDS-YES', 'COMPOSE-PRIVILEGED', 'COMPOSE-HOST-NETWORK', 'COMPOSE-PLAINTEXT-SECRET', 'TOPO-FLAT-NETWORK', 'TOPO-SERVICE-6379']) {
    assert.ok(ruleIds.has(id), `expected ${id}`);
  }
  const defaultDeny = vuln.checks.find((c) => c.id === 'FW-DEFAULT-DENY');
  assert.equal(defaultDeny.status, 'fail');
  for (const f of vuln.findings) {
    assert.ok(f.file && f.title && f.severity && f.remediation, 'network finding has evidence fields');
  }
  const hardened = analyzeNetwork({ files: samples.find((s) => s.id === 'network-hardened').files });
  assert.equal(hardened.findings.length, 0, `hardened should have no findings, got ${hardened.findings.map((f) => f.ruleId).join(', ')}`);
  assert.ok(hardened.checks.length >= 15);
  assert.ok(hardened.checks.every((c) => c.status === 'pass'), 'all hardened checks pass');
});

// ---------------------------------------------------------------------------
// Forensics
// ---------------------------------------------------------------------------
test('forensic analysis hashes evidence read-only, parses timeline and correlates events', () => {
  const sample = listForensicsSamples().find((s) => s.id === 'sample-auth-log');
  const content = sample.contentText;
  const expectedHash = crypto.createHash('sha256').update(content, 'utf8').digest('hex');
  const result = analyzeForensics({ file: { name: sample.name, contentText: content }, caseId: 'CASE-TEST-01', examiner: 'Test Analyst', referenceYear: 2026 });
  assert.equal(result.evidence.hashes.sha256, expectedHash);
  assert.equal(result.evidence.type, 'UTF-8 text');
  assert.equal(result.evidence.sizeBytes, Buffer.byteLength(content));
  assert.equal(result.timeline.length, 16);
  assert.equal(result.custody.originalModified, false);
  assert.equal(result.custody.caseId, 'CASE-TEST-01');
  assert.ok(result.custody.custodyId.startsWith('COC-CASETEST01'));
  const first = result.timeline[0];
  assert.equal(first.timestamp, '2026-01-14T02:11:03.000Z');
  assert.equal(first.category, 'auth-failure');
  const ruleIds = new Set(result.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('FOR-BRUTE-FORCE-SUCCESS'));
  assert.ok(ruleIds.has('FOR-MULTISTAGE-CHAIN'));
  assert.ok(ruleIds.has('FOR-ACCOUNT-CHANGE-11'));
  const brute = result.findings.find((f) => f.ruleId === 'FOR-BRUTE-FORCE-SUCCESS');
  assert.deepEqual(brute.lineNumbers, [1, 2, 3, 4, 5, 6, 7]);
  assert.ok(brute.evidence.length === 7);
  // re-analysis produces the same hash: the evidence is unchanged
  const again = analyzeForensics({ file: { name: sample.name, contentText: content }, caseId: 'CASE-TEST-01', referenceYear: 2026 });
  assert.equal(again.evidence.hashes.sha256, expectedHash);
  assert.equal(content, sample.contentText, 'supplied content string was not mutated');
});

test('forensic analysis parses web logs and identifies binary files by magic bytes', () => {
  const web = listForensicsSamples().find((s) => s.id === 'sample-web-log');
  const result = analyzeForensics({ file: { name: web.name, contentText: web.contentText }, referenceYear: 2026 });
  assert.equal(result.timeline.length, 7);
  assert.ok(result.findings.some((f) => f.ruleId === 'FOR-WEB-ATTACK-1' && f.severity === 'high'));
  assert.ok(result.findings.some((f) => f.ruleId === 'FOR-WEB-LOGIN-SUCCESS'));
  assert.ok(result.indicators.some((i) => i.type === 'ipv4' && i.value === '203.0.113.45' && /documentation range/i.test(i.note || '')));

  const bin = listForensicsSamples().find((s) => s.id === 'sample-capture');
  const png = analyzeForensics({ file: { name: bin.name, contentBase64: bin.contentBase64 } });
  assert.equal(png.evidence.type, 'PNG image');
  assert.equal(png.evidence.sizeBytes, 68);
  assert.equal(png.timeline.length, 0);
  assert.equal(png.findings.length, 0);
});

test('notes with ISO timestamps are parsed as note events, not syslog', () => {
  const note = listForensicsSamples().find((s) => s.id === 'sample-note');
  const result = analyzeForensics({ file: { name: note.name, contentText: note.contentText }, referenceYear: 2026 });
  assert.equal(result.timeline.length, 3);
  assert.ok(result.timeline.every((e) => e.category === 'note'));
});

// ---------------------------------------------------------------------------
// Threat intelligence
// ---------------------------------------------------------------------------
test('threat intelligence parses defanged indicators, scores confidence and maps synthetic relationships', async () => {
  assert.equal(refang('hxxps://cdn-update-sync[.]example/a[.]sh'), 'https://cdn-update-sync.example/a.sh');
  assert.equal(defang('http://cdn-update-sync.example/payload.sh'), 'hxxp://cdn-update-sync[.]example/payload[.]sh');
  const result = await analyzeThreatIntel({ text: THREAT_DATASET_META.sampleInput, live: false });
  assert.equal(result.indicators.length, 7);
  assert.equal(result.summary.datasetMatches, 5);
  assert.equal(result.liveEnrichmentRequested, false);
  assert.ok(result.relationships.edges.length >= 3);
  for (const i of result.indicators) {
    assert.ok(i.confidence >= 0.05 && i.confidence <= 0.95);
    assert.ok(i.confidenceFactors.length >= 3);
    assert.ok(i.sources.length >= 1);
    assert.equal(i.live, null);
  }
  const domain = result.indicators.find((i) => i.value === 'cdn-update-sync.example');
  assert.ok(domain && domain.datasetMatch && domain.datasetMatch.role === 'command-and-control');
  assert.ok(result.report.markdown.includes('Threat Intelligence Report'));
  assert.ok(result.report.markdown.includes('synthetic'));
  assert.equal(result.dataset.synthetic, true);
  // unmatched, non-synthetic indicator is not falsely attributed
  const unmatched = await analyzeThreatIntel({ text: 'unknown.example-service.org', live: false });
  assert.equal(unmatched.indicators.length, 1);
  assert.equal(unmatched.indicators[0].datasetMatch, null);
  assert.equal(unmatched.summary.datasetMatches, 0);
  assert.match(unmatched.indicators[0].assessment, /Not found in the bundled dataset/);
});

test('indicator extraction handles hashes, emails, CVEs and empty input', () => {
  const inds = extractIndicators('a@example.com CVE-2024-3400 ' + 'a'.repeat(64) + ' ' + 'b'.repeat(40) + ' ' + 'c'.repeat(32));
  assert.ok(inds.some((i) => i.type === 'email'));
  assert.ok(inds.some((i) => i.type === 'cve' && i.value === 'CVE-2024-3400'));
  assert.equal(inds.filter((i) => ['sha256', 'sha1', 'md5'].includes(i.type)).length, 3);
});

// ---------------------------------------------------------------------------
// Research workflow
// ---------------------------------------------------------------------------
test('research decomposes a question, retrieves local evidence and documents gaps', () => {
  const { store, cleanup } = tempStore();
  try {
    const ransomware = runResearch({ question: 'How should a small team prepare for ransomware?', store });
    assert.equal(ransomware.intent.type, 'guidance');
    assert.ok(ransomware.objectives.length >= 4);
    assert.ok(ransomware.sources.length >= 1);
    assert.ok(ransomware.sources.some((s) => /ransomware/i.test(s.title)));
    assert.ok(ransomware.evidence[0].excerpts.length >= 1);
    assert.ok(ransomware.gaps.some((g) => /No live web search/i.test(g)));
    assert.ok(ransomware.savedReportId);
    assert.ok(ransomware.markdown.includes('## 1. Research objectives'));
    assert.ok(ransomware.markdown.includes('not fetched'));

    const compare = runResearch({ question: 'Compare SAST and DAST for a small team', store });
    assert.equal(compare.intent.type, 'comparison');
    assert.equal(compare.comparison.available, true);
    assert.ok(compare.comparison.rows.length >= 4);
    assert.ok(compare.sources.length >= 2);
    assert.ok(compare.markdown.includes('| Dimension |'));

    const sameEntry = runResearch({ question: 'What is the difference between symmetric and asymmetric encryption?', store });
    assert.equal(sameEntry.comparison.available, true);
    assert.equal(sameEntry.comparison.singleSource, true);
    assert.ok(sameEntry.markdown.includes('| Dimension | symmetric | asymmetric encryption |'));

    const unknown = runResearch({ question: 'How do Arctic terns navigate during long migration flights?', store });
    assert.equal(unknown.sources.length, 0);
    assert.ok(unknown.gaps.some((g) => /No matching local knowledge entries/i.test(g)));
    assert.ok(unknown.gaps.some((g) => /No live web search/i.test(g)));
    assert.match(unknown.synthesis, /cannot provide an evidence-backed synthesis/i);
    assert.equal(unknown.confidence.level, 'none');

    const threat = runResearch({ question: 'What are the latest emerging threats to TLS and quantum key distribution?', store });
    assert.ok(threat.gaps.some((g) => /current-event|threat-feed/i.test(g)));
    assert.ok(threat.gaps.some((g) => /not covered/i.test(g)));
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// Incident response
// ---------------------------------------------------------------------------
test('incident generator structures evidence and enforces the human approval gate', () => {
  const { store, cleanup } = tempStore();
  try {
    const result = generateIncident(
      {
        title: 'Suspected SSH compromise on edge-gw',
        notes: '2026-01-14T02:11:03Z Failed logins observed.\n2026-01-14T02:12:04Z Successful login for deploy.',
        assets: 'edge-gw, deploy account',
        analyst: 'Test Analyst',
        findings: [
          { title: 'Repeated SSH authentication failures followed by a successful login', severity: 'high', category: 'Authentication anomaly', message: '6 failures then success from 203.0.113.45', remediation: 'Rotate credentials', confidence: 0.8, file: 'auth.log', line: 7 },
          { title: 'Hardcoded credential or secret in source code', severity: 'high', category: 'Hardcoded credentials', message: 'Literal secret', remediation: 'Rotate secret', file: 'app.py', line: 15 },
        ],
      },
      { store },
    );
    assert.ok(result.incidentId.startsWith('INC-'));
    assert.equal(result.severity, 'high');
    assert.equal(result.evidence.length, 4, '2 findings + notes + affected assets');
    assert.ok(result.evidence.some((e) => e.type === 'asset-scope'));
    assert.ok(result.impact.areas.length >= 2);
    assert.ok(result.impact.unknowns.length >= 1);
    assert.ok(result.timeline.some((t) => t.timestamp === '2026-01-14T02:11:03.000Z'));
    assert.ok(result.containment.immediate.length >= 2);
    assert.ok(result.containment.immediate.every((r) => r.requiresHumanApproval === true && /not executed/.test(r.status)));
    assert.ok(result.containment.shortTerm.length >= 1);
    assert.equal(result.humanApproval.required, true);
    assert.equal(result.humanApproval.status, 'pending');
    assert.ok(result.humanApproval.checklist.every((c) => c.status === 'pending'));
    assert.ok(result.markdown.includes('Human approval required'));
    assert.ok(result.markdown.includes('pending human'));
    assert.ok(result.savedReportId);
    assert.ok(store.getReport(result.savedReportId).markdown.includes('## 5. Timeline'));

    const noEvidence = generateIncident({ title: 'Empty incident', notes: '', findings: [], artifacts: [] });
    assert.ok(noEvidence.error);
    const noTitle = generateIncident({ title: '', notes: 'something' });
    assert.ok(noTitle.error);
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// Lab safety
// ---------------------------------------------------------------------------
test('lab scanner refuses non-loopback targets before any request is made', async () => {
  await assert.rejects(() => scanLab({ baseUrl: 'http://example.com', variant: 'vuln' }), (err) => err.status === 403 && /loopback/i.test(err.message));
  await assert.rejects(() => scanLab({ baseUrl: 'http://192.168.1.10:8787', variant: 'vuln' }), (err) => err.status === 403);
  await assert.rejects(() => scanLab({ baseUrl: 'not a url', variant: 'vuln' }), (err) => err.status === 400);
});

// ---------------------------------------------------------------------------
// Brain
// ---------------------------------------------------------------------------
test('brain registry is honest and the seven-stage pipeline never claims an LLM', async () => {
  const { store, cleanup } = tempStore();
  try {
    assert.ok(CAPABILITY_REGISTRY.length >= 14);
    assert.ok(CAPABILITY_REGISTRY.some((c) => c.id === 'llm_generation' && c.status === 'planned'));
    assert.ok(CAPABILITY_REGISTRY.some((c) => c.id === 'autonomous_actions' && c.status === 'not-implemented'));
    assert.match(AI_DISCLOSURE, /No external LLM/i);

    const reply = await handleBrainChat({ message: 'What can you do?', sessionId: 'brain-meta', store });
    assert.equal(reply.intent, 'meta');
    assert.equal(reply.stages.length, 7);
    assert.deepEqual(reply.stages.map((s) => s.key), ['understand', 'capability', 'gather', 'analyse', 'check', 'explain', 'recommend']);
    assert.equal(reply.modelConnected, false);
    assert.equal(reply.reasoningMode, 'deterministic-orchestration');
    assert.equal(reply.toolsUsed.length, 0);
    assert.match(reply.reply, /no external (?:LLM|AI model)/i);
    assert.equal(reply.capability.id, 'intent_router');
  } finally {
    cleanup();
  }
});

test('brain asks for evidence instead of fabricating findings when no artifact exists', async () => {
  const { store, cleanup } = tempStore();
  try {
    const reply = await handleBrainChat({ message: 'Explain the findings', sessionId: 'brain-empty', store });
    assert.equal(reply.intent, 'artifact_explain');
    assert.equal(reply.toolsUsed.length, 0);
    assert.equal(reply.artifactsUsed.length, 0);
    assert.match(reply.reply, /don't have an analysis artifact/i);
    assert.equal(reply.stages.find((s) => s.key === 'analyse').status, 'skipped');
    assert.equal(reply.grounding.length, 0);
  } finally {
    cleanup();
  }
});

test('brain analyses pasted code, stores the artifact and grounds follow-up explanations', async () => {
  const { store, cleanup } = tempStore();
  try {
    const code = '```python\nimport hashlib\n\ndef store(password):\n    return hashlib.md5(password.encode()).hexdigest()\n```';
    const first = await handleBrainChat({ message: `Analyse this code:\n${code}`, sessionId: 'brain-code', store });
    assert.equal(first.intent, 'pasted_code');
    assert.equal(first.toolsUsed.length, 1);
    assert.equal(first.toolsUsed[0].name, 'analyzeCode');
    assert.ok(first.generatedArtifactId);
    assert.match(first.reply, /hashlib|password|Weak|unsafe/i);
    const artifact = store.getSession('brain-code').artifacts[0];
    assert.equal(artifact.kind, 'code');
    assert.ok(artifact.data.findings.length >= 1);

    const follow = await handleBrainChat({ message: 'Explain the findings', sessionId: 'brain-code', store });
    assert.equal(follow.intent, 'artifact_explain');
    assert.equal(follow.toolsUsed.length, 0, 'explanation of stored artifact must not claim a new tool run');
    assert.ok(follow.artifactsUsed.some((a) => a.id === artifact.id));
    assert.ok(follow.grounding.some((g) => g.type === 'artifact' && g.id === artifact.id));

    const plain = await handleBrainChat({ message: 'Summarise the findings in simple terms', sessionId: 'brain-code', store, audience: 'plain' });
    assert.equal(plain.audience, 'plain');
    assert.match(plain.reply, /In plain terms|serious|issue/i);

    const incident = await handleBrainChat({ message: 'Generate an incident report from this analysis', sessionId: 'brain-code', store });
    assert.equal(incident.intent, 'incident_create');
    assert.equal(incident.toolsUsed[0].name, 'generateIncident');
    assert.ok(incident.savedReportId);
    assert.match(incident.reply, /No containment action was taken/i);
    assert.match(incident.reply, /human approval/i);

    const reports = await handleBrainChat({ message: 'What reports are saved?', sessionId: 'brain-code', store });
    assert.equal(reports.intent, 'reports_list');
    assert.match(reports.reply, /Incident:/);
  } finally {
    cleanup();
  }
});

test('brain retrieves grounded concepts and labels them as local knowledge', async () => {
  const { store, cleanup } = tempStore();
  try {
    const reply = await handleBrainChat({ message: 'What is SQL injection?', sessionId: 'brain-concept', store });
    assert.equal(reply.intent, 'concept');
    assert.equal(reply.capability.id, 'explanation');
    assert.equal(reply.toolsUsed.length, 0);
    assert.ok(reply.grounding.some((g) => g.id === 'kb-sql-injection'));
    assert.match(reply.reply, /parameterised|parameterized|bound parameters/i);
    assert.ok(reply.stages.every((s) => s.status !== 'skipped' || s.key === 'analyse'));
    assert.match(reply.reply, /no external AI model|No external AI model/i);

    const plainConcept = await handleBrainChat({ message: 'Explain zero trust in simple terms', sessionId: 'brain-concept', store, audience: 'plain' });
    assert.equal(plainConcept.intent, 'concept');
    assert.ok(plainConcept.grounding.some((g) => g.id === 'kb-network-segmentation'));
    assert.doesNotMatch(plainConcept.reply, /That sounds stressful|Report it to your IT/i);
    assert.match(plainConcept.reply, /plain-language explanation/i);
  } finally {
    cleanup();
  }
});

test('brain runs the research workflow for comparisons and saves a report', async () => {
  const { store, cleanup } = tempStore();
  try {
    const reply = await handleBrainChat({ message: 'Compare SAST and DAST', sessionId: 'brain-research', store });
    assert.equal(reply.intent, 'research');
    assert.equal(reply.capability.id, 'research');
    assert.equal(reply.toolsUsed.length, 1);
    assert.equal(reply.toolsUsed[0].name, 'runResearch');
    assert.ok(reply.savedReportId);
    assert.match(reply.reply, /Research report saved/);
    assert.match(reply.reply, /not performed|No live web research/i);
    const report = store.getReport(reply.savedReportId);
    assert.equal(report.kind, 'research');
    assert.ok(report.markdown.includes('## 5. Comparison'));
  } finally {
    cleanup();
  }
});

test('brain handles threat indicators, session memory, persistent notes and human-centred guidance', async () => {
  const { store, cleanup } = tempStore();
  try {
    const threat = await handleBrainChat({ message: 'Analyse these indicators: 203[.]0[.]113[.]45 cdn-update-sync[.]example', sessionId: 'brain-human', store });
    assert.equal(threat.intent, 'threat_action');
    assert.equal(threat.toolsUsed[0].name, 'analyzeThreatIntel');
    assert.match(threat.reply, /synthetic/i);

    const remember = await handleBrainChat({ message: 'Remember that the staging gateway is edge-gw-02', sessionId: 'brain-human', store });
    assert.equal(remember.intent, 'save_fact');
    assert.equal(store.getSession('brain-human').facts.length, 1);
    const recall = await handleBrainChat({ message: 'What do you remember in this session?', sessionId: 'brain-human', store });
    assert.equal(recall.intent, 'memory_recall');
    assert.match(recall.reply, /edge-gw-02/);
    assert.match(recall.reply, /Session context|session context/i);

    const before = store.stats().knowledgeEntries;
    const note = await handleBrainChat({ message: 'Save note: Review zero trust segmentation before the pilot', sessionId: 'brain-human', store });
    assert.equal(note.intent, 'save_note');
    assert.equal(store.stats().knowledgeEntries, before + 1);
    const added = store.listKnowledge({ q: 'Review zero trust segmentation before the pilot' }).find((e) => e.kind === 'user-note');
    assert.ok(added, 'saved user note is searchable');
    assert.equal(added.kind, 'user-note');

    const concern = await handleBrainChat({ message: 'I think I clicked a phishing link — what should I do?', sessionId: 'brain-human', store, audience: 'plain' });
    assert.equal(concern.intent, 'human_guidance');
    assert.ok(concern.grounding.some((g) => g.id === 'kb-phishing'));
    assert.match(concern.reply, /Report it/i);
    assert.match(concern.reply, /not an assessment/i);

    const unknown = await handleBrainChat({ message: 'zzzz qqqq nonexistent topic', sessionId: 'brain-human', store });
    assert.equal(unknown.intent, 'fallback');
    assert.equal(unknown.toolsUsed.length, 0);
    assert.match(unknown.reply, /invent|grounded|couldn't find/i);
  } finally {
    cleanup();
  }
});
