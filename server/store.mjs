import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { uid, nowIso } from './engine/util.mjs';
import { KNOWLEDGE_SEED } from './data/knowledge.seed.mjs';
import { searchKnowledge } from './engine/textSearch.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_DATA_DIR = process.env.NEXA_DATA_DIR || path.join(HERE, '.runtime');

const CATEGORIES = [
  'Web Security',
  'Cryptography',
  'Secure Development',
  'Network Security',
  'Defensive Operations',
  'Digital Forensics',
  'Incident Response',
  'Threat Intelligence',
  'Vulnerability Management',
  'Human Factors',
  'AI & Security',
  'Learning & Knowledge',
  'Research Notes',
];

const INTERACTION_STYLES = ['balanced', 'concise', 'mentor', 'friendly', 'formal'];

function defaultProfile() {
  return { displayName: '', interactionStyle: 'balanced', memoryEnabled: true };
}

function normaliseProfile(profile) {
  return {
    ...defaultProfile(),
    ...(profile && typeof profile === 'object' ? profile : {}),
    interactionStyle: INTERACTION_STYLES.includes(profile?.interactionStyle) ? profile.interactionStyle : 'balanced',
    memoryEnabled: profile?.memoryEnabled !== false,
  };
}

export function createStore({ dataDir = DEFAULT_DATA_DIR } = {}) {
  fs.mkdirSync(dataDir, { recursive: true });
  const paths = {
    knowledge: path.join(dataDir, 'knowledge.json'),
    reports: path.join(dataDir, 'reports.json'),
    sessions: path.join(dataDir, 'sessions.json'),
    custody: path.join(dataDir, 'custody.json'),
    websiteAssessments: path.join(dataDir, 'website-assessments.json'),
  };
  const writeJson = (file, value) => fs.writeFileSync(file, JSON.stringify(value, null, 2), 'utf8');
  const readJson = (file, fallback) => {
    try {
      if (!fs.existsSync(file)) return fallback;
      return JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch {
      return fallback;
    }
  };

  let knowledge, reports, sessions, custody, websiteAssessments;
  if (!fs.existsSync(paths.knowledge)) writeJson(paths.knowledge, KNOWLEDGE_SEED);
  knowledge = readJson(paths.knowledge, KNOWLEDGE_SEED);
  reports = readJson(paths.reports, []);
  sessions = readJson(paths.sessions, {});
  custody = readJson(paths.custody, []);
  websiteAssessments = readJson(paths.websiteAssessments, []);
  if (!Array.isArray(websiteAssessments)) websiteAssessments = [];

  const saveKnowledge = () => writeJson(paths.knowledge, knowledge);
  const saveReports = () => writeJson(paths.reports, reports);
  const saveSessions = () => writeJson(paths.sessions, sessions);
  const saveCustody = () => writeJson(paths.custody, custody);
  const saveWebsiteAssessments = () => writeJson(paths.websiteAssessments, websiteAssessments);

  return {
    dataDir,
    paths,

    // ---------------- Knowledge ----------------
    knowledgeCategories() {
      const used = [...new Set(knowledge.map((k) => k.category))];
      return ['All', ...CATEGORIES.filter((c) => used.includes(c) || c === 'Research Notes'), ...used.filter((c) => !CATEGORIES.includes(c))];
    },
    listKnowledge({ q = '', category = 'All', limit = 100, kind } = {}) {
      let pool = knowledge;
      if (kind) pool = pool.filter((k) => k.kind === kind);
      const results = searchKnowledge(pool, q, { category, limit });
      return results.map(({ relevance, matchedTerms, ...entry }) => ({ ...entry, relevance, matchedTerms }));
    },
    getKnowledge(id) {
      return knowledge.find((k) => k.id === id) || null;
    },
    addKnowledge({ title, category, tags = [], summary, content, sourceName, sourceUrl, kind = 'user-note', metadata }) {
      const now = nowIso();
      const cleanTitle = String(title || '').trim().slice(0, 180);
      const cleanContent = String(content || '').trim().slice(0, 120000);
      if (!cleanTitle || !cleanContent) return { error: 'Title and content are required.' };
      const safeKind = kind === 'learned-document' ? 'learned-document' : 'user-note';
      const entry = {
        id: `${safeKind === 'learned-document' ? 'kb-doc' : 'kb-note'}-${uid('n').slice(2)}`,
        title: cleanTitle,
        category: category && String(category).trim() ? String(category).slice(0, 60) : safeKind === 'learned-document' ? 'Learning & Knowledge' : 'Research Notes',
        tags: (Array.isArray(tags) ? tags : String(tags || '').split(','))
          .map((t) => String(t).trim().toLowerCase())
          .filter(Boolean)
          .slice(0, 12),
        summary: String(summary || cleanContent.slice(0, 220)).trim().slice(0, 600),
        content: cleanContent,
        source: { name: String(sourceName || (safeKind === 'learned-document' ? 'Approved document' : 'User research note')).slice(0, 180), url: sourceUrl ? String(sourceUrl).slice(0, 500) : undefined },
        kind: safeKind,
        ...(metadata ? { metadata } : {}),
        createdAt: now,
        updatedAt: now,
      };
      knowledge.unshift(entry);
      saveKnowledge();
      return { entry };
    },
    deleteKnowledge(id) {
      const idx = knowledge.findIndex((k) => k.id === id);
      if (idx === -1) return { error: 'Knowledge entry not found.', status: 404 };
      if (!['user-note', 'learned-document'].includes(knowledge[idx].kind)) return { error: 'Curated knowledge entries are read-only.', status: 403 };
      const [removed] = knowledge.splice(idx, 1);
      saveKnowledge();
      return { removed };
    },

    // ---------------- Reports ----------------
    listReports({ kind } = {}) {
      const list = [...reports].sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
      return list.filter((r) => !kind || r.kind === kind).map(({ data, ...rest }) => ({ ...rest, hasData: Boolean(data) }));
    },
    getReport(id) {
      return reports.find((r) => r.id === id) || null;
    },
    addReport({ kind, title, summary, markdown, data, createdBy = 'NEXA', tags = [], sessionId }) {
      const report = {
        id: `rep_${uid('r').slice(2)}`,
        kind: kind || 'general',
        title: String(title || 'Untitled report').slice(0, 200),
        summary: String(summary || '').slice(0, 600),
        markdown: String(markdown || ''),
        data: data ?? null,
        createdBy: String(createdBy || 'NEXA').slice(0, 80),
        tags: Array.isArray(tags) ? tags.slice(0, 12) : [],
        sessionId,
        createdAt: nowIso(),
      };
      reports.unshift(report);
      if (reports.length > 200) reports.length = 200;
      saveReports();
      return report;
    },
    deleteReport(id) {
      const idx = reports.findIndex((r) => r.id === id);
      if (idx === -1) return { error: 'Report not found.', status: 404 };
      const [removed] = reports.splice(idx, 1);
      saveReports();
      return { removed };
    },

    // ---------------- Sessions / memory ----------------
    getSession(id) {
      const sid = String(id || 'default').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64) || 'default';
      if (!sessions[sid]) {
        sessions[sid] = { id: sid, createdAt: nowIso(), updatedAt: nowIso(), audience: 'technical', messages: [], artifacts: [], facts: [], profile: defaultProfile() };
        saveSessions();
      }
      const s = sessions[sid];
      s.profile = normaliseProfile(s.profile);
      if (!Array.isArray(s.messages)) s.messages = [];
      if (!Array.isArray(s.artifacts)) s.artifacts = [];
      if (!Array.isArray(s.facts)) s.facts = [];
      return s;
    },
    saveSession(session) {
      session.updatedAt = nowIso();
      if (session.messages.length > 80) session.messages = session.messages.slice(-80);
      sessions[session.id] = session;
      saveSessions();
      return session;
    },
    updateProfile(sessionId, patch = {}) {
      const s = this.getSession(sessionId);
      const p = normaliseProfile(s.profile);
      if (patch.displayName !== undefined) p.displayName = String(patch.displayName || '').trim().slice(0, 60);
      if (patch.interactionStyle !== undefined && INTERACTION_STYLES.includes(patch.interactionStyle)) p.interactionStyle = patch.interactionStyle;
      if (patch.memoryEnabled !== undefined) p.memoryEnabled = patch.memoryEnabled !== false;
      s.profile = p;
      if (patch.audience === 'plain' || patch.audience === 'technical') s.audience = patch.audience;
      return this.saveSession(s);
    },
    appendMessage(sessionId, message) {
      const s = this.getSession(sessionId);
      if (s.profile.memoryEnabled === false) return s;
      s.messages.push({ ...message, timestamp: message.timestamp || nowIso() });
      return this.saveSession(s);
    },
    setAudience(sessionId, audience) {
      const s = this.getSession(sessionId);
      s.audience = audience === 'plain' ? 'plain' : 'technical';
      return this.saveSession(s);
    },
    addArtifact(sessionId, artifact) {
      const s = this.getSession(sessionId);
      const record = {
        id: artifact.id || uid('art'),
        kind: artifact.kind || 'analysis',
        title: artifact.title || 'Analysis result',
        createdAt: artifact.createdAt || nowIso(),
        summary: artifact.summary || '',
        data: artifact.data || {},
      };
      if (s.profile.memoryEnabled === false) return { ...record, persisted: false };
      s.artifacts.unshift(record);
      if (s.artifacts.length > 12) s.artifacts = s.artifacts.slice(0, 12);
      this.saveSession(s);
      return record;
    },
    addFact(sessionId, fact) {
      const s = this.getSession(sessionId);
      if (s.profile.memoryEnabled === false) return s;
      s.facts = s.facts || [];
      s.facts.push({ text: String(fact).slice(0, 400), at: nowIso() });
      if (s.facts.length > 20) s.facts = s.facts.slice(-20);
      return this.saveSession(s);
    },
    deleteFact(sessionId, index) {
      const s = this.getSession(sessionId);
      const i = Number(index);
      if (!Number.isInteger(i) || i < 0 || i >= s.facts.length) return { error: 'Session fact not found.', status: 404 };
      const [removed] = s.facts.splice(i, 1);
      this.saveSession(s);
      return { removed, facts: s.facts };
    },
    deleteArtifact(sessionId, artifactId) {
      const s = this.getSession(sessionId);
      const i = s.artifacts.findIndex((a) => a.id === artifactId);
      if (i === -1) return { error: 'Session artifact not found.', status: 404 };
      const [removed] = s.artifacts.splice(i, 1);
      this.saveSession(s);
      return { removed: { id: removed.id, title: removed.title } };
    },
    clearSessionMemory(sessionId) {
      const s = this.getSession(sessionId);
      s.messages = [];
      s.artifacts = [];
      s.facts = [];
      this.saveSession(s);
      return s;
    },
    listSessions() {
      return Object.values(sessions)
        .sort((a, b) => String(b.updatedAt).localeCompare(String(a.updatedAt)))
        .map((s) => ({ id: s.id, createdAt: s.createdAt, updatedAt: s.updatedAt, audience: s.audience, messageCount: s.messages.length, artifactCount: s.artifacts.length }));
    },
    memoryOverview(sessionId) {
      const s = this.getSession(sessionId);
      const memoryEnabled = s.profile.memoryEnabled !== false;
      return {
        session: { id: s.id, createdAt: s.createdAt, updatedAt: s.updatedAt, audience: s.audience },
        profile: s.profile,
        memoryEnabled,
        limits: { messagesKept: 80, artifactsKept: 12, factsKept: 20, reportsKept: 200, custodyKept: 100 },
        conversation: {
          messageCount: s.messages.length,
          userMessages: s.messages.filter((m) => m.role === 'user').length,
          nexaMessages: s.messages.filter((m) => m.role === 'nexa').length,
          recent: s.messages.slice(-6).map((m) => ({ role: m.role, content: String(m.content || '').slice(0, 280), timestamp: m.timestamp })),
        },
        sessionArtifacts: s.artifacts.map(({ data, ...a }) => ({ ...a, findingCount: data?.findingCount ?? data?.findingsCount ?? data?.totalFindings ?? undefined })),
        facts: s.facts || [],
        persistent: {
          knowledgeEntries: knowledge.length,
          userNotes: knowledge.filter((k) => k.kind === 'user-note').length,
          learnedDocuments: knowledge.filter((k) => k.kind === 'learned-document').length,
          savedReports: reports.length,
          custodyRecords: custody.length,
          storage: 'Server-side JSON workspace (server/.runtime by default)',
          scope: 'Persists across browser reloads and sessions on this machine. This is a local prototype store, not a multi-user database.',
        },
        temporary: {
          note: memoryEnabled
            ? 'Conversation messages, analysis artifacts and facts are scoped to this session ID and kept only as recent, user-controlled working context. Knowledge entries and reports are the persistent layer.'
            : 'Session memory is paused by the user. New messages, artifacts and facts are not being stored. Existing saved knowledge, documents and reports remain available for you to review or delete.',
          sessionIdsSeen: Object.keys(sessions).length,
        },
      };
    },

    // ---------------- Website Security Lab assessments ----------------
    websiteSummary(a) {
      return {
        id: a.id,
        reference: a.reference,
        status: a.status,
        environment: a.environment,
        createdAt: a.createdAt,
        startedAt: a.startedAt || null,
        completedAt: a.completedAt || null,
        target: a.target ? { hostname: a.target.hostname, href: a.target.href, origin: a.target.origin, scheme: a.target.scheme, port: a.target.port, finalUrl: a.target.finalUrl || null } : null,
        score: a.score ? { value: a.score.value, rating: a.score.rating, maxScore: a.score.maxScore } : null,
        coverage: a.coverage ? { percent: a.coverage.percent, completed: a.coverage.completed, planned: a.coverage.planned, notTested: a.coverage.notTested } : null,
        findingCount: Array.isArray(a.findings) ? a.findings.length : 0,
        severityCounts: a.score?.severityCounts || null,
        error: a.error || null,
      };
    },
    saveWebsiteAssessment(assessment) {
      const idx = websiteAssessments.findIndex((a) => a.id === assessment.id);
      if (idx === -1) websiteAssessments.unshift(assessment);
      else websiteAssessments[idx] = assessment;
      websiteAssessments.sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
      if (websiteAssessments.length > 100) websiteAssessments.length = 100;
      saveWebsiteAssessments();
      return assessment;
    },
    listWebsiteAssessments(sessionId) {
      const sid = String(sessionId || '');
      return websiteAssessments
        .filter((a) => a.sessionId === sid)
        .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
        .map((a) => this.websiteSummary(a));
    },
    getWebsiteAssessment(id, sessionId) {
      const a = websiteAssessments.find((x) => x.id === id);
      if (!a) return null;
      if (sessionId !== undefined && a.sessionId !== String(sessionId || '')) return null;
      return a;
    },
    websiteAssessmentsForSession(sessionId) {
      const sid = String(sessionId || '');
      return websiteAssessments.filter((a) => a.sessionId === sid);
    },
    deleteWebsiteAssessment(id, sessionId) {
      const idx = websiteAssessments.findIndex((x) => x.id === id && x.sessionId === String(sessionId || ''));
      if (idx === -1) return { error: 'Assessment not found.', status: 404 };
      const [removed] = websiteAssessments.splice(idx, 1);
      saveWebsiteAssessments();
      return { removed: this.websiteSummary(removed) };
    },

    // ---------------- Custody ----------------
    addCustody(record) {
      custody.unshift(record);
      if (custody.length > 100) custody.length = 100;
      saveCustody();
      return record;
    },
    listCustody() {
      return [...custody];
    },

    stats() {
      return {
        knowledgeEntries: knowledge.length,
        curatedEntries: knowledge.filter((k) => k.kind === 'curated').length,
        userNotes: knowledge.filter((k) => k.kind === 'user-note').length,
        learnedDocuments: knowledge.filter((k) => k.kind === 'learned-document').length,
        reports: reports.length,
        custodyRecords: custody.length,
        websiteAssessments: websiteAssessments.length,
        sessions: Object.keys(sessions).length,
        dataDir,
      };
    },
  };
}
