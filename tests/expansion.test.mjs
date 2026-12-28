import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createStore } from '../server/store.mjs';
import { ingestDocuments, compareDocuments, LEARNING_ENGINE_INFO } from '../server/engine/learning.mjs';
import { handleBrainChat } from '../server/engine/brain.mjs';
import { createNexaServer } from '../server/app.mjs';

const DOC_A = `Zero Trust Implementation Notes (synthetic training document)

Zero trust makes access decisions from identity, device posture and request context rather than network location. Begin with an inventory of users, devices and services, then apply least-privilege access and continuous verification.

Identity is the first control plane. Use phishing-resistant multi-factor authentication for privileged and remote access. Keep sessions short-lived, bind them to device posture where possible, and revoke them when risk signals change.

Segmentation limits lateral movement. Workloads communicate over explicit least-privilege flows with default-deny policies between zones. Management interfaces belong behind a bastion or identity-aware proxy with logging and human approval.

Visibility matters as much as prevention. Central logging of authentication, policy changes and unusual network flows enables detection and investigation.

Current gaps in this note: legacy application guidance, cost model and operational ownership after deployment.

Human review and approval are required before consequential action. Human review and approval protect shared understanding and clear communication.`;

const DOC_B = `Incident Response Runbook Notes (synthetic training document)

Preparation is the foundation of incident response. Maintain an asset inventory, tested backups, logging coverage and role assignments before an incident occurs. A named incident commander coordinates responders and stakeholders.

Detection and analysis begin with validation. Confirm scope and preserve original logs before changes. Record timelines in UTC and document every decision.

Containment decisions have business impact. Short-term containment may include isolating a host, disabling an account or blocking a malicious address, always with human approval. Eradication removes the root cause; recovery restores trusted systems and monitors for recurrence.

After recovery, hold a lessons-learned review with concrete owned actions and update playbooks and detection rules.

Current gaps in this note: legal notification checklist, cloud-provider procedures and recovery-time objectives.

Human review and approval are required before consequential action. Human review and approval protect shared understanding and clear communication.`;

function tempStore() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexa-exp-'));
  return { store: createStore({ dataDir: dir }), cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

// ---------------------------------------------------------------------------
// Learning engine
// ---------------------------------------------------------------------------
test('document learning requires approval, processes real text and detects duplicates', () => {
  const { store, cleanup } = tempStore();
  try {
    const denied = ingestDocuments({ files: [{ name: 'a.md', content: DOC_A }], approved: false, store });
    assert.ok(denied.error);
    assert.equal(denied.status, 400);
    assert.equal(store.listKnowledge({ kind: 'learned-document' }).length, 0);

    const res = ingestDocuments({
      files: [
        { name: 'zero-trust-notes.md', content: DOC_A },
        { name: 'incident-response-notes.md', content: DOC_B },
        { name: 'unsupported.pdf', content: 'PDF placeholder' },
      ],
      approved: true,
      store,
      tags: 'team-notes, review',
      note: 'Synthetic training docs for demonstration',
    });
    assert.equal(res.approval, 'explicit-user-confirmation');
    assert.equal(res.summary.ingested, 2);
    assert.equal(res.summary.rejected, 1);
    const learned = res.documents.filter((d) => d.status === 'learned');
    assert.equal(learned.length, 2);
    for (const d of learned) {
      assert.equal(d.sha256.length, 64);
      assert.ok(d.wordCount > 70);
      assert.ok(d.chunkCount >= 1);
      assert.ok(d.keywords.length >= 4);
      assert.ok(d.summary.length > 30);
      assert.ok(d.entryId.startsWith('kb-doc-'));
    }
    assert.match(res.summary.note, /did not train|not train/i);

    const stored = store.getKnowledge(learned[0].entryId);
    assert.equal(stored.kind, 'learned-document');
    assert.equal(stored.metadata.sha256, learned[0].sha256);
    assert.equal(stored.metadata.wordCount, learned[0].wordCount);
    assert.match(stored.source.name, /Approved upload/);
    assert.ok(stored.tags.includes('learned-document'));
    assert.ok(stored.tags.includes('team-notes'));

    // retrieval is lexical and limited to learned documents
    const search = store.listKnowledge({ kind: 'learned-document', q: 'segmentation identity' });
    assert.ok(search.length >= 1);
    assert.ok(search.every((e) => e.kind === 'learned-document'));
    assert.match(search[0].title, /Zero Trust/i);

    // duplicate by content hash
    const dup = ingestDocuments({ files: [{ name: 'renamed-copy.md', content: DOC_A }], approved: true, store });
    assert.equal(dup.summary.ingested, 0);
    assert.equal(dup.summary.duplicates, 1);
    assert.equal(dup.documents[0].status, 'duplicate');

    // explicitly labelled as document processing, not model training
    assert.match(LEARNING_ENGINE_INFO.honesty, /Real document processing/i);
    assert.match(LEARNING_ENGINE_INFO.limitations[0], /not training/i);
  } finally {
    cleanup();
  }
});

test('learning comparison is transparent about lexical overlap and limits', () => {
  const { store, cleanup } = tempStore();
  try {
    ingestDocuments({ files: [{ name: 'zero-trust-notes.md', content: DOC_A }, { name: 'incident-response-notes.md', content: DOC_B }], approved: true, store });
    const docs = store.listKnowledge({ kind: 'learned-document' });
    const a = docs.find((d) => /Zero Trust/i.test(d.title));
    const b = docs.find((d) => /Incident Response/i.test(d.title));
    const cmp = compareDocuments({ store, idA: a.id, idB: b.id });
    assert.equal(cmp.rows.length, 5);
    assert.ok(cmp.a.keywords.length >= 4 && cmp.b.keywords.length >= 4);
    assert.ok(cmp.sharedKeywords.length >= 1, 'synthetic notes share common terms');
    assert.ok(cmp.overlap > 0 && cmp.overlap <= 1);
    assert.match(cmp.note, /lexical comparison/i);
    assert.match(cmp.note, /does not|not a semantic|not a factual/i);
    assert.match(compareDocuments({ store, idA: a.id, idB: a.id }).error, /two different/i);
    assert.equal(compareDocuments({ store, idA: a.id, idB: 'missing' }).status, 404);

    // only learned-document entries besides curated; deletion allowed
    const del = store.deleteKnowledge(a.id);
    assert.equal(del.removed.id, a.id);
    assert.equal(store.getKnowledge(a.id), null);
    assert.equal(store.deleteKnowledge('kb-owasp-top10').status, 403);
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// Memory controls
// ---------------------------------------------------------------------------
test('user-controlled memory supports deletion, pausing and clearing without losing the profile', () => {
  const { store, cleanup } = tempStore();
  try {
    const sid = 'mem-test';
    store.appendMessage(sid, { role: 'user', content: 'hello' });
    store.addArtifact(sid, { id: 'art-a', kind: 'code', title: 'A', summary: 'A' });
    store.addArtifact(sid, { id: 'art-b', kind: 'code', title: 'B', summary: 'B' });
    store.addFact(sid, 'fact one');
    store.addFact(sid, 'fact two');
    let mem = store.memoryOverview(sid);
    assert.equal(mem.memoryEnabled, true);
    assert.equal(mem.conversation.messageCount, 1);
    assert.equal(mem.sessionArtifacts.length, 2);
    assert.equal(mem.facts.length, 2);
    assert.equal(mem.limits.messagesKept, 80);

    const delFact = store.deleteFact(sid, 0);
    assert.equal(delFact.facts.length, 1);
    assert.equal(delFact.facts[0].text, 'fact two');
    assert.equal(store.deleteFact(sid, 99).status, 404);
    const delArt = store.deleteArtifact(sid, 'art-a');
    assert.equal(delArt.removed.id, 'art-a');
    mem = store.memoryOverview(sid);
    assert.deepEqual(mem.sessionArtifacts.map((a) => a.id), ['art-b']);

    store.updateProfile(sid, { displayName: 'Alex', interactionStyle: 'mentor' });
    store.updateProfile(sid, { memoryEnabled: false });
    mem = store.memoryOverview(sid);
    assert.equal(mem.memoryEnabled, false);
    assert.equal(mem.profile.displayName, 'Alex');
    assert.equal(mem.profile.interactionStyle, 'mentor');
    assert.match(mem.temporary.note, /paused/i);

    // while paused nothing new is stored
    store.appendMessage(sid, { role: 'user', content: 'should not persist' });
    const blocked = store.addArtifact(sid, { id: 'art-c', kind: 'code', title: 'C' });
    assert.equal(blocked.persisted, false);
    store.addFact(sid, 'fact three');
    mem = store.memoryOverview(sid);
    assert.equal(mem.conversation.messageCount, 1);
    assert.equal(mem.sessionArtifacts.length, 1);
    assert.equal(mem.facts.length, 1);

    // clearing removes session context but keeps profile/settings
    store.clearSessionMemory(sid);
    mem = store.memoryOverview(sid);
    assert.equal(mem.conversation.messageCount, 0);
    assert.equal(mem.sessionArtifacts.length, 0);
    assert.equal(mem.facts.length, 0);
    assert.equal(mem.profile.displayName, 'Alex');
    assert.equal(mem.profile.memoryEnabled, false);

    store.updateProfile(sid, { memoryEnabled: true, interactionStyle: 'invalid-style' });
    mem = store.memoryOverview(sid);
    assert.equal(mem.memoryEnabled, true);
    assert.equal(mem.profile.interactionStyle, 'mentor', 'invalid style is ignored');
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// Brain integration: style, memory pause, learning recall
// ---------------------------------------------------------------------------
test('brain applies personality styles and respects paused memory', async () => {
  const { store, cleanup } = tempStore();
  try {
    const sid = 'style-test';
    const mentor = await handleBrainChat({ message: 'What is SQL injection?', sessionId: sid, store, style: 'mentor', audience: 'plain' });
    assert.equal(mentor.personality.style, 'mentor');
    assert.equal(mentor.personality.label, 'Mentor');
    assert.ok(mentor.personality.principles.length >= 5);
    assert.match(mentor.reply, /step by step/i);
    assert.equal(mentor.memory.enabled, true);
    assert.equal(store.getSession(sid).profile.interactionStyle, 'mentor');

    const concise = await handleBrainChat({ message: 'Compare SAST and DAST', sessionId: sid, store, style: 'concise' });
    assert.equal(concise.personality.style, 'concise');
    assert.ok(concise.followUps.length <= 2);

    const remember = await handleBrainChat({ message: 'Remember that the lab gateway is edge-gw-07', sessionId: sid, store });
    assert.equal(remember.intent, 'save_fact');
    assert.equal(store.getSession(sid).facts.length, 1);

    store.updateProfile(sid, { memoryEnabled: false });
    const recall = await handleBrainChat({ message: 'What do you remember in this session?', sessionId: sid, store });
    assert.equal(recall.intent, 'memory_recall');
    assert.equal(recall.memory.enabled, false);
    assert.match(recall.reply, /paused/i);

    const blocked = await handleBrainChat({ message: 'Remember that this should not be stored', sessionId: sid, store });
    assert.equal(blocked.intent, 'save_fact');
    assert.match(blocked.reply, /paused/i);
    assert.equal(store.getSession(sid).facts.length, 1, 'no new fact stored while paused');

    const artifactsBeforePausedPaste = store.getSession(sid).artifacts.length;
    const pasted = await handleBrainChat({ message: 'Analyse this code:\n```python\nAPI_KEY = "sk_live_abc12345"\n```', sessionId: sid, store });
    assert.equal(pasted.intent, 'pasted_code');
    assert.equal(store.getSession(sid).artifacts.length, artifactsBeforePausedPaste, 'artifact is not persisted while memory is paused');
  } finally {
    cleanup();
  }
});

test('brain recalls learned documents as local evidence and keeps the honest distinction', async () => {
  const { store, cleanup } = tempStore();
  try {
    const empty = await handleBrainChat({ message: 'What have you learned from my documents?', sessionId: 'learn-brain', store });
    assert.equal(empty.intent, 'learning_recall');
    assert.equal(empty.capability.id, 'learning_documents');
    assert.match(empty.reply, /haven't learned from any documents/i);

    ingestDocuments({ files: [{ name: 'zero-trust-notes.md', content: DOC_A }], approved: true, store });
    const res = await handleBrainChat({ message: 'What have you learned from my documents?', sessionId: 'learn-brain', store });
    assert.equal(res.intent, 'learning_recall');
    assert.match(res.reply, /Zero Trust Implementation Notes/);
    assert.match(res.reply, /not trained|no model was trained|Not model training/i);
    assert.ok(res.grounding.some((g) => g.type === 'knowledge'));
  } finally {
    cleanup();
  }
});

// ---------------------------------------------------------------------------
// API integration for expansion capabilities
// ---------------------------------------------------------------------------
let server;
let baseUrl;
let tmpDir;
let apiStore;

async function req(method, p, { body, session = 'exp-api' } = {}) {
  const headers = { 'x-nexa-session': session };
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(baseUrl + p, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await res.text();
  let data;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  return { status: res.status, data };
}

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexa-exp-api-'));
  apiStore = createStore({ dataDir: tmpDir });
  server = createNexaServer({ store: apiStore, enableStatic: false });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((r) => server.close(r));
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('capabilities registry publishes the expanded unified architecture honestly', async () => {
  const res = await req('GET', '/api/capabilities');
  assert.equal(res.status, 200);
  const ids = new Set(res.data.capabilities.map((c) => c.id));
  for (const id of ['voice_intelligence', 'memory_identity', 'learning_documents', 'humanoid_embodiment', 'personality_interaction', 'multilingual_voice', 'robotics_sensors']) {
    assert.ok(ids.has(id), `missing registry entry ${id}`);
  }
  const byId = Object.fromEntries(res.data.capabilities.map((c) => [c.id, c]));
  assert.equal(byId.humanoid_embodiment.status, 'planned');
  assert.match(byId.humanoid_embodiment.honesty, /No physical humanoid robot/i);
  assert.equal(byId.voice_intelligence.status, 'browser-api');
  assert.equal(byId.multilingual_voice.status, 'planned');
  assert.equal(byId.learning_documents.status, 'implemented');
  assert.equal(byId.memory_identity.status, 'implemented');
  assert.ok(res.data.engines.learning?.name);
  assert.ok(res.data.brain.notImplemented.some((x) => /humanoid robotics/i.test(x)));
});

test('learning API enforces approval, ingests, retrieves, compares and saves a learning report', async () => {
  const denied = await req('POST', '/api/learning/ingest', { body: { files: [{ name: 'a.md', content: DOC_A }] } });
  assert.equal(denied.status, 400);
  assert.match(denied.data.error, /approval|authorised/i);

  const ing = await req('POST', '/api/learning/ingest', {
    body: { files: [{ name: 'zero-trust-notes.md', content: DOC_A }, { name: 'incident-response-notes.md', content: DOC_B }], approved: true, tags: 'api-test', note: 'synthetic' },
    session: 'learn-api',
  });
  assert.equal(ing.status, 200);
  assert.equal(ing.data.summary.ingested, 2);
  const ids = ing.data.entries.map((e) => e.id);
  assert.equal(ids.length, 2);

  const docs = await req('GET', '/api/learning/documents');
  assert.equal(docs.status, 200);
  assert.equal(docs.data.count, 2);
  assert.equal(docs.data.engine.name, 'NEXA document learning workflow');

  const search = await req('GET', '/api/knowledge?kind=learned-document&q=containment%20approval');
  assert.ok(search.status === 200);
  assert.ok(search.data.entries.length >= 1);
  assert.ok(search.data.entries.every((e) => e.kind === 'learned-document'));

  const cmp = await req('POST', '/api/learning/compare', { body: { idA: ids[0], idB: ids[1] } });
  assert.equal(cmp.status, 200);
  assert.equal(cmp.data.rows.length, 5);
  assert.ok(cmp.data.sharedKeywords.length >= 1);
  assert.match(cmp.data.note, /lexical/i);

  const report = await req('POST', '/api/reports', { body: { kind: 'learning', title: 'Learning comparison test', markdown: '# Learning comparison', summary: 'lexical' } });
  assert.equal(report.status, 201);
  const list = await req('GET', '/api/reports?kind=learning');
  assert.ok(list.data.reports.some((r) => r.id === report.data.report.id));

  const del = await req('DELETE', `/api/knowledge/${ids[0]}`);
  assert.equal(del.status, 200);
  assert.equal((await req('GET', '/api/learning/documents')).data.count, 1);
});

test('memory API exposes profile, pause, delete, clear and export controls', async () => {
  const sid = 'mem-api';
  const settings = await req('POST', '/api/memory/settings', { body: { displayName: 'Alex', interactionStyle: 'friendly', memoryEnabled: true, audience: 'plain' }, session: sid });
  assert.equal(settings.status, 200);
  assert.equal(settings.data.settings.profile.displayName, 'Alex');
  assert.equal(settings.data.settings.profile.interactionStyle, 'friendly');
  assert.equal(settings.data.settings.session.audience, 'plain');

  const fact = await req('POST', '/api/memory/facts', { body: { text: 'Gateway is edge-gw-09' }, session: sid });
  assert.equal(fact.status, 201);
  assert.equal(fact.data.facts.length, 1);

  const code = await req('POST', '/api/analyze/code', { body: { sampleId: 'vulnerable-express' }, session: sid });
  assert.equal(code.status, 200);
  const beforeArtifacts = (await req('GET', `/api/memory/overview?sessionId=${sid}`)).data.sessionArtifacts.length;
  assert.equal(beforeArtifacts, 1);

  const pause = await req('POST', '/api/memory/settings', { body: { memoryEnabled: false }, session: sid });
  assert.equal(pause.data.settings.memoryEnabled, false);
  assert.match(pause.data.settings.temporary.note, /paused/i);

  const blockedFact = await req('POST', '/api/memory/facts', { body: { text: 'Should not store' }, session: sid });
  assert.equal(blockedFact.status, 409);
  const pausedCode = await req('POST', '/api/analyze/code', { body: { sampleId: 'vulnerable-express' }, session: sid });
  assert.equal(pausedCode.status, 200);
  const overviewPaused = await req('GET', `/api/memory/overview?sessionId=${sid}`);
  assert.equal(overviewPaused.data.sessionArtifacts.length, 1, 'no new artifact stored while paused');

  const exportRes = await req('GET', `/api/memory/export?sessionId=${sid}`);
  assert.equal(exportRes.status, 200);
  assert.equal(exportRes.data.type, 'NEXA local memory export');
  assert.equal(exportRes.data.profile.displayName, 'Alex');
  assert.ok(exportRes.data.limits.artifactsKept === 12);

  // resume, delete individual items, then clear
  await req('POST', '/api/memory/settings', { body: { memoryEnabled: true }, session: sid });
  const delFact = await req('DELETE', `/api/memory/facts/0?sessionId=${sid}`);
  assert.equal(delFact.status, 200);
  assert.equal(delFact.data.facts.length, 0);
  const artifactId = overviewPaused.data.sessionArtifacts[0].id;
  const delArt = await req('DELETE', `/api/memory/artifacts/${encodeURIComponent(artifactId)}?sessionId=${sid}`);
  assert.equal(delArt.status, 200);

  const cleared = await req('DELETE', `/api/memory/session?sessionId=${sid}`);
  assert.equal(cleared.status, 200);
  assert.equal(cleared.data.overview.conversation.messageCount, 0);
  assert.equal(cleared.data.overview.sessionArtifacts.length, 0);
  assert.equal(cleared.data.overview.facts.length, 0);
  assert.equal(cleared.data.overview.profile.displayName, 'Alex', 'profile survives clearing memory');
});

test('brain chat API passes style, audience and reports personality + memory status', async () => {
  const res = await req('POST', '/api/brain/chat', { body: { message: 'What is zero trust?', style: 'formal', audience: 'technical' }, session: 'style-api' });
  assert.equal(res.status, 200);
  assert.equal(res.data.personality.style, 'formal');
  assert.equal(res.data.personality.label, 'Formal');
  assert.match(res.data.reply, /Prepared for review/i);
  assert.equal(res.data.memory.enabled, true);
  assert.equal(res.data.modelConnected, false);
  const mem = await req('GET', '/api/memory/overview?sessionId=style-api');
  assert.equal(mem.data.profile.interactionStyle, 'formal');
  assert.equal(mem.data.session.audience, 'technical');
});
