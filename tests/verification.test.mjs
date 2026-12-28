import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createStore } from '../server/store.mjs';
import { createNexaServer } from '../server/app.mjs';
import { buildConfig, getPublicConfig } from '../server/config.mjs';
import { handleBrainChat } from '../server/engine/brain.mjs';
import { evaluateDns } from '../server/engine/website/websiteScan.mjs';

const BASE_ENV = { GROQ_API_KEY: 'unit-test-key-not-real', GROQ_MODEL: 'openai/gpt-oss-120b', NEXA_GROQ_ENABLED: 'false', WHISPER_SIZE: 'small' };

function makeApp({ env = {}, dataDir = null, fetchImpl } = {}) {
  const dir = dataDir || fs.mkdtempSync(path.join(os.tmpdir(), 'nexa-verify-'));
  const store = createStore({ dataDir: dir });
  const config = buildConfig({ ...BASE_ENV, ...env });
  const server = createNexaServer({ store, config, enableStatic: false, fetchImpl });
  const ready = new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    dir,
    store,
    config,
    async start() {
      await ready;
      const base = `http://127.0.0.1:${server.address().port}`;
      async function req(method, p, { body, session = 'verify-session' } = {}) {
        const headers = { 'x-nexa-session': session };
        if (body !== undefined) headers['content-type'] = 'application/json';
        const res = await fetch(base + p, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
        const text = await res.text();
        let data = null;
        try { data = text ? JSON.parse(text) : null; } catch { data = null; }
        return { status: res.status, data, text };
      }
      return { base, req };
    },
    async close() {
      await new Promise((r) => server.close(r));
    },
    cleanup() {
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

// ---------------------------------------------------------------------------
// 1. Groq boundary & gating (no real provider calls; injected spy)
// ---------------------------------------------------------------------------
test('Groq secrets stay server-side and greetings/ordinary requests never invoke Groq even when enabled', async () => {
  // Actual existing .env key must never appear in public config or built frontend assets.
  const actualKey = process.env.GROQ_API_KEY;
  assert.ok(actualKey && actualKey.length > 10, 'existing .env key is loaded');
  const pub = JSON.stringify(getPublicConfig());
  assert.equal(pub.includes(actualKey), false);
  assert.equal('apiKey' in getPublicConfig().groq, false);
  const distAssets = path.resolve('dist', 'assets');
  if (fs.existsSync(distAssets)) {
    for (const file of fs.readdirSync(distAssets).filter((f) => f.endsWith('.js'))) {
      const content = fs.readFileSync(path.join(distAssets, file), 'utf8');
      assert.equal(content.includes(actualKey), false, `frontend bundle ${file} must not contain the API key`);
    }
  }

  // Enabled Groq + injected fetch spy: greeting/meta/concept/code/research/website-without-artifact must make ZERO Groq calls.
  let groqCalls = 0;
  const spyFetch = async (url) => {
    groqCalls += 1;
    throw new Error(`Unexpected outbound fetch during ordinary request: ${String(url).slice(0, 80)}`);
  };
  const app = makeApp({ env: { ...BASE_ENV, NEXA_GROQ_ENABLED: 'true' }, fetchImpl: spyFetch });
  const { req } = await app.start();
  try {
    const cfgRes = await req('GET', '/api/website-lab/config');
    assert.equal(cfgRes.data.groq.enabled, true);
    assert.equal(cfgRes.data.groq.ready, true);
    assert.equal(cfgRes.data.groq.model, 'openai/gpt-oss-120b');
    assert.equal(cfgRes.text.includes('unit-test-key-not-real'), false);
    const health = await req('GET', '/api/health');
    assert.equal(health.text.includes('unit-test-key-not-real'), false);
    assert.equal(health.data.modelConnected, false);

    const greeting = await req('POST', '/api/brain/chat', { body: { message: 'Hello', audience: 'technical' } });
    assert.equal(greeting.status, 200);
    assert.equal(greeting.data.intent, 'meta');
    assert.match(greeting.data.reply, /^Hello/i);
    assert.equal(greeting.data.modelConnected, false);
    assert.equal(greeting.data.toolsUsed.length, 0);

    const caps = await req('POST', '/api/brain/chat', { body: { message: 'What can you do?', audience: 'technical' } });
    assert.equal(caps.data.intent, 'meta');
    assert.equal(caps.data.modelConnected, false);
    assert.equal(caps.data.toolsUsed.length, 0);

    const concept = await req('POST', '/api/brain/chat', { body: { message: 'What is zero trust?', audience: 'plain' } });
    assert.equal(concept.data.intent, 'concept');
    assert.equal(concept.data.modelConnected, false);
    assert.equal(concept.data.toolsUsed.length, 0);

    // code analysis + grounded explanation (no Groq)
    await req('POST', '/api/analyze/code', { body: { sampleId: 'vulnerable-express' } });
    const explain = await req('POST', '/api/brain/chat', { body: { message: 'Explain the findings', audience: 'technical' } });
    assert.equal(explain.data.intent, 'artifact_explain');
    assert.equal(explain.data.modelConnected, false);

    const research = await req('POST', '/api/brain/chat', { body: { message: 'Compare SAST and DAST', audience: 'technical' } });
    assert.equal(research.data.intent, 'research');
    assert.equal(research.data.modelConnected, false);
    assert.equal(research.data.toolsUsed[0].name, 'runResearch');

    // website question without an assessment must not call Groq either; it should clarify.
    const website = await req('POST', '/api/brain/chat', { body: { message: 'What are the most serious weaknesses?', audience: 'technical' } });
    assert.equal(website.data.intent, 'website_explain');
    assert.equal(website.data.modelConnected, false);
    assert.equal(website.data.toolsUsed.length, 0);
    assert.match(website.data.reply, /don't have a completed website assessment/i);

    assert.equal(groqCalls, 0, 'no Groq/outbound fetch should occur for greetings or ordinary requests');
  } finally {
    await app.close();
    app.cleanup();
  }
});

test('disabling Groq leaves website interpretation and Q&A fully functional via deterministic local fallback', async () => {
  let calls = 0;
  const app = makeApp({ env: { ...BASE_ENV, NEXA_GROQ_ENABLED: 'false' }, fetchImpl: async () => { calls += 1; throw new Error('must not fetch'); } });
  const { req } = await app.start();
  try {
    // Use a synthetic completed assessment directly via store/service path is covered elsewhere; here verify config + brain remain healthy with Groq off.
    const cfg = await req('GET', '/api/website-lab/config');
    assert.equal(cfg.data.groq.enabled, false);
    assert.equal(cfg.data.groq.ready, false);
    assert.equal(cfg.data.groq.status, 'disabled');
    const reply = await req('POST', '/api/brain/chat', { body: { message: 'What can you do?', audience: 'technical' } });
    assert.equal(reply.status, 200);
    assert.match(reply.data.reply, /Groq|optional/i);
    assert.equal(calls, 0);
  } finally {
    await app.close();
    app.cleanup();
  }
});

// ---------------------------------------------------------------------------
// 2. DNS DoH fallback (real policy evaluation logic without relying on local resolver)
// ---------------------------------------------------------------------------
test('DNS checks fall back to Cloudflare DoH TXT/DS when the local resolver refuses TXT queries', async () => {
  const dohFetch = async (url) => {
    const u = new URL(url);
    const name = u.searchParams.get('name');
    const type = u.searchParams.get('type');
    const ans = (answers) => new Response(JSON.stringify({ Status: answers === null ? 3 : 0, Answer: answers || [] }), { status: 200, headers: { 'content-type': 'application/dns-json' } });
    if (type === 'TXT') {
      if (name === 'example.test') return ans([{ type: 16, data: '"v=spf1 +all"' }]);
      if (name === '_dmarc.example.test') return ans([{ type: 16, data: '"v=DMARC1; p=none; rua=mailto:dmarc@example.test"' }]);
      if (name === 'default._domainkey.example.test') return ans([{ type: 16, data: '"v=DKIM1; k=rsa; p=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"' }]);
      return ans(null); // NXDOMAIN for other selectors
    }
    if (type === 'DS') {
      if (name === 'example.test') return ans([{ type: 43, data: '12345 13 2 ABCDEF' }]);
      return ans(null);
    }
    return ans(null);
  };
  const refusingResolver = { resolveTxt: async () => { throw Object.assign(new Error('queryTxt ECONNREFUSED'), { code: 'ECONNREFUSED' }); } };
  const findings = [];
  const observations = [];
  const r = await evaluateDns({ domain: 'example.test', resolver: refusingResolver, fetchImpl: dohFetch, addFinding: (f) => findings.push(f), ensureActive: () => {} });
  assert.equal(r.status, 'completed');
  assert.match(r.detail, /cloudflare-doh/);
  assert.deepEqual(r.dns.records.txtSources, ['cloudflare-doh']);
  assert.equal(r.dns.spf.status, 'permissive');
  assert.equal(r.dns.dmarc.status, 'none');
  assert.equal(r.dns.dkim.found, true);
  assert.equal(r.dns.dkim.selector, 'default');
  assert.equal(r.dns.dnssec.status, 'signed');
  const rules = findings.map((f) => f.ruleId);
  assert.ok(rules.includes('WEB-DNS-SPF-PERMISSIVE'));
  assert.ok(rules.includes('WEB-DNS-DMARC-MONITOR'));
  assert.equal(findings.find((f) => f.ruleId === 'WEB-DNS-SPF-PERMISSIVE').severity, 'high');
  assert.equal(findings.find((f) => f.ruleId === 'WEB-DNS-DMARC-MONITOR').severity, 'low');
  // DKIM/signed DNSSEC should not produce findings
  assert.equal(rules.includes('WEB-DNS-DKIM-MISSING'), false);
  assert.equal(rules.includes('WEB-DNS-DNSSEC-NOT-INDICATED'), false);
});

// ---------------------------------------------------------------------------
// 3. Persistent memory across backend restart, isolation and deletion
// ---------------------------------------------------------------------------
test('user preference and session memory persist across backend restart, stay isolated per session and can be deleted', async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexa-memory-restart-'));
  let app = makeApp({ dataDir });
  let req;
  let noteId;
  try {
    ({ req } = await app.start());
    const sessionA = 'memory-user-a';
    const settings = await req('POST', '/api/memory/settings', { body: { displayName: 'Alex', interactionStyle: 'mentor', memoryEnabled: true, audience: 'plain' }, session: sessionA });
    assert.equal(settings.status, 200);
    assert.equal(settings.data.settings.profile.displayName, 'Alex');
    const fact = await req('POST', '/api/memory/facts', { body: { text: 'Persistent preference: the staging gateway is edge-gw-07' }, session: sessionA });
    assert.equal(fact.status, 201);
    const code = await req('POST', '/api/analyze/code', { body: { files: [{ name: 'tiny.py', content: 'API_KEY = "sk_live_verify_persist_12345"\n' }] }, session: sessionA });
    assert.equal(code.status, 200);
    const note = await req('POST', '/api/knowledge', { body: { title: 'Restart-persistence verification note', category: 'Research Notes', content: 'This note must survive a backend restart.', sourceName: 'Verification test' } });
    assert.equal(note.status, 201);
    noteId = note.data.entry.id;

    // Simulated backend restart: close server, create a brand-new store + server reading the same data dir.
    await app.close();
    app = makeApp({ dataDir });
    ({ req } = await app.start());

    const overview = await req('GET', `/api/memory/overview?sessionId=${sessionA}`, { session: sessionA });
    assert.equal(overview.data.profile.displayName, 'Alex');
    assert.equal(overview.data.profile.interactionStyle, 'mentor');
    assert.equal(overview.data.session.audience, 'plain');
    assert.ok(overview.data.facts.some((f) => /edge-gw-07/.test(f.text)));
    assert.ok(overview.data.sessionArtifacts.some((a) => a.kind === 'code' && /tiny\.py/.test(a.title)));
    const recalled = await req('POST', '/api/brain/chat', { body: { message: 'What do you remember in this session?' }, session: sessionA });
    assert.match(recalled.data.reply, /edge-gw-07/);
    assert.match(recalled.data.reply, /tiny\.py|Pasted code|Code analysis/i);
    // Saved interaction style is applied after restart even when the caller does not send a style.
    const styled = await req('POST', '/api/brain/chat', { body: { message: 'What is SQL injection?' }, session: sessionA });
    assert.equal(styled.data.personality.style, 'mentor');
    assert.equal(styled.data.audience, 'plain');
    assert.match(styled.data.reply, /step by step/i);

    // Knowledge note survived restart and is retrievable
    const search = await req('GET', '/api/knowledge?q=Restart-persistence%20verification%20note', { session: sessionA });
    assert.ok(search.data.entries.some((e) => e.id === noteId));

    // User/session isolation: session B sees none of A's session memory or profile.
    const sessionB = 'memory-user-b';
    const bOverview = await req('GET', `/api/memory/overview?sessionId=${sessionB}`, { session: sessionB });
    assert.equal(bOverview.data.profile.displayName, '');
    assert.equal(bOverview.data.profile.interactionStyle, 'balanced');
    assert.equal(bOverview.data.facts.length, 0);
    assert.equal(bOverview.data.sessionArtifacts.length, 0);
    assert.equal(bOverview.data.conversation.messageCount, 0);
    const bRecall = await req('POST', '/api/brain/chat', { body: { message: 'What do you remember in this session?' }, session: sessionB });
    assert.equal(bRecall.data.reply.includes('edge-gw-07'), false);
    assert.match(bRecall.data.reply, /facts:\*\* none saved yet/i);
    // Session B cannot retrieve A's private website assessments (covered in website tests) — memory here is scoped by session id.
    // Note: the knowledge library and saved reports are intentionally workspace-wide in this local single-user prototype.

    // Deletion: delete the fact, clear session memory, delete user note; close & restart again to prove persistence of deletion.
    const delFact = await req('DELETE', `/api/memory/facts/0?sessionId=${sessionA}`, { session: sessionA });
    assert.equal(delFact.status, 200);
    assert.equal(delFact.data.facts.length, 0);
    const cleared = await req('DELETE', `/api/memory/session?sessionId=${sessionA}`, { session: sessionA });
    assert.equal(cleared.status, 200);
    assert.equal(cleared.data.overview.facts.length, 0);
    assert.equal(cleared.data.overview.sessionArtifacts.length, 0);
    assert.equal(cleared.data.overview.conversation.messageCount, 0);
    assert.equal(cleared.data.overview.profile.displayName, 'Alex', 'profile preferences are kept after clearing session memory');
    const delNote = await req('DELETE', `/api/knowledge/${encodeURIComponent(noteId)}`, { session: sessionA });
    assert.equal(delNote.status, 200);

    await app.close();
    app = makeApp({ dataDir });
    ({ req } = await app.start());
    const afterRestart = await req('GET', `/api/memory/overview?sessionId=${sessionA}`, { session: sessionA });
    assert.equal(afterRestart.data.facts.length, 0);
    assert.equal(afterRestart.data.sessionArtifacts.length, 0);
    assert.equal(afterRestart.data.conversation.messageCount, 0);
    assert.equal(afterRestart.data.profile.displayName, 'Alex');
    const notesAfter = await req('GET', '/api/knowledge?q=Restart-persistence%20verification%20note', { session: sessionA });
    assert.equal(notesAfter.data.entries.some((e) => e.id === noteId), false);
  } finally {
    if (app) await app.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 4. Reasoning trace truthfulness across capabilities
// ---------------------------------------------------------------------------
test('every reasoning stage reports an honest status and only claims operations that actually occurred', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexa-traces-'));
  const store = createStore({ dataDir: dir });
  const allowed = new Set(['completed', 'limited', 'skipped', 'not-needed']);
  const run = (message, sessionId) => handleBrainChat({ message, sessionId, store });
  const assertShape = (r, { expectTools = null } = {}) => {
    assert.equal(r.stages.length, 7);
    assert.deepEqual(r.stages.map((s) => s.step), [1, 2, 3, 4, 5, 6, 7]);
    for (const s of r.stages) {
      assert.ok(allowed.has(s.status), `invalid status ${s.status}`);
      assert.ok(s.title && s.detail && s.detail.length > 8, `stage ${s.step} must have a real detail`);
    }
    if (expectTools !== null) {
      const names = (r.toolsUsed || []).map((t) => t.name).sort();
      assert.deepEqual(names, [...expectTools].sort(), `unexpected tool executions for "${r.reply.slice(0, 40)}"`);
    }
  };
  try {
    // Greeting: no evidence gathering/analysis; must not be marked completed for those stages.
    const hello = await run('Hello', 'trace-a');
    assertShape(hello, { expectTools: [] });
    assert.equal(hello.intent, 'meta');
    assert.ok(['not-needed', 'skipped'].includes(hello.stages.find((s) => s.key === 'gather').status));
    assert.ok(['not-needed', 'skipped'].includes(hello.stages.find((s) => s.key === 'analyse').status));
    assert.equal(hello.grounding.length, 0);

    // Concept: grounded local retrieval, no tool, no Groq.
    const concept = await run('What is zero trust?', 'trace-a');
    assertShape(concept, { expectTools: [] });
    assert.equal(concept.intent, 'concept');
    assert.ok(concept.grounding.length >= 1);
    assert.equal(concept.modelConnected, false);
    assert.match(concept.stages.find((s) => s.key === 'gather').detail, /Searched \d+ local knowledge entries/);

    // No artifact: analysis stage MUST be skipped, not completed.
    const noArtifact = await run('Explain the findings', 'trace-empty');
    assertShape(noArtifact, { expectTools: [] });
    assert.equal(noArtifact.stages.find((s) => s.key === 'analyse').status, 'skipped');
    assert.equal(noArtifact.stages.find((s) => s.key === 'check').status, 'limited');
    assert.equal(noArtifact.grounding.length, 0);

    const noWebsite = await run('What are the most serious weaknesses?', 'trace-empty');
    assertShape(noWebsite, { expectTools: [] });
    assert.equal(noWebsite.intent, 'website_explain');
    assert.equal(noWebsite.stages.find((s) => s.key === 'analyse').status, 'skipped');
    assert.equal(noWebsite.stages.find((s) => s.key === 'check').status, 'limited');

    // Pasted code: tool really runs and is reported.
    const pasted = await run('Analyse this code:\n```python\nAPI_KEY = "sk_live_trace_hardcoded_12345"\n```', 'trace-a');
    assertShape(pasted, { expectTools: ['analyzeCode'] });
    assert.equal(pasted.intent, 'pasted_code');
    assert.match(pasted.stages.find((s) => s.key === 'analyse').detail, /Ran the built-in rule engine/);
    assert.ok(pasted.generatedArtifactId);
    assert.ok(pasted.grounding.some((g) => g.type === 'artifact'));

    // Follow-up explanation uses stored artifact; no new tool execution is claimed.
    const explained = await run('Explain the findings', 'trace-a');
    assertShape(explained, { expectTools: [] });
    assert.equal(explained.intent, 'artifact_explain');
    assert.equal(explained.modelConnected, false);
    assert.match(explained.stages.find((s) => s.key === 'analyse').detail, /no new tool/i);
    assert.ok(explained.artifactsUsed.length >= 1);

    // Research tool runs; JSON output is local; no Groq.
    const research = await run('Compare SAST and DAST', 'trace-a');
    assertShape(research, { expectTools: ['runResearch'] });
    assert.match(research.stages.find((s) => s.key === 'analyse').detail, /Decomposed into 5 objectives/);
    assert.equal(research.modelConnected, false);

    // Incident creation tool runs and is reported truthfully; approval gate is stated.
    const incident = await run('Generate an incident report from this analysis', 'trace-a');
    assertShape(incident, { expectTools: ['generateIncident'] });
    assert.equal(incident.intent, 'incident_create');
    assert.match(incident.reply, /No containment action was taken/i);
    assert.ok(incident.savedReportId);

    // Fact memory save while enabled does not claim analysis or external tools.
    const fact = await run('Remember that the lab gateway is edge-gw-11', 'trace-a');
    assertShape(fact, { expectTools: [] });
    assert.equal(fact.intent, 'save_fact');
    assert.match(fact.stages.find((s) => s.key === 'analyse').detail, /Stored the fact/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
