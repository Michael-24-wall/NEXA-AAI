import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createStore } from './store.mjs';
import { analyzeCode, toolAvailability, SAST_ENGINE_INFO } from './engine/codeAnalysis.mjs';
import { analyzeNetwork, NETWORK_ENGINE_INFO } from './engine/networkAudit.mjs';
import { analyzeForensics, FORENSICS_ENGINE_INFO } from './engine/forensics.mjs';
import { analyzeThreatIntel, THREAT_ENGINE_INFO } from './engine/threatIntel.mjs';
import { scanLab, LAB_ENGINE_INFO } from './engine/labScanner.mjs';
import { runResearch, RESEARCH_ENGINE_INFO } from './engine/research.mjs';
import { generateIncident, INCIDENT_ENGINE_INFO } from './engine/incident.mjs';
import { handleBrainChat, CAPABILITY_REGISTRY, BRAIN_INFO, AI_DISCLOSURE } from './engine/brain.mjs';
import { ingestDocuments, compareDocuments, LEARNING_ENGINE_INFO } from './engine/learning.mjs';
import { assessQuantumInventory, QUANTUM_ENGINE_INFO, PQC_STANDARDS } from './engine/quantum.mjs';
import { AUTONOMY_INFO, AUTONOMY_LEVELS, AUTONOMY_ACTIONS, evaluateAutonomyPolicy } from './engine/autonomy.mjs';
import { getConfig, getPublicConfig } from './config.mjs';
import { createWebsiteLabService } from './engine/website/service.mjs';
import { listCodeSamples, getCodeSample } from './data/codeSamples.mjs';
import { listNetworkSamples } from './data/networkSamples.mjs';
import { listForensicsSamples } from './data/forensicsSamples.mjs';
import { listQuantumSamples, getQuantumSample } from './data/quantumSamples.mjs';
import { THREAT_DATASET_META, THREAT_INDICATORS, THREAT_RELATIONSHIPS } from './data/threatDataset.mjs';
import { CURATED_REFERENCES } from './data/knowledge.seed.mjs';
import { isLoopbackHost } from './engine/util.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');

const LAB_VARIANTS = [
  { id: 'vuln', label: 'Intentionally vulnerable lab app', path: '/lab/vuln/', description: 'Synthetic training target with missing security headers, insecure cookie flags, an exposed X-Powered-By banner, reachable development endpoints and a vulnerable dependency manifest.', expected: 'Expected: header, cookie, exposed-endpoint and dependency findings' },
  { id: 'hardened', label: 'Hardened reference lab app', path: '/lab/hardened/', description: 'Synthetic hardened reference with security headers, flagged cookies, no banner and development endpoints returning 404. Useful as a false-positive check.', expected: 'Expected: all implemented checks pass' },
];

function json(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body), 'Cache-Control': 'no-store' });
  res.end(body);
}

function errorJson(res, status, message, extra = {}) {
  json(res, status, { error: message, ...extra });
}

function readBody(req, limitBytes = 6_000_000) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limitBytes) {
        reject(Object.assign(new Error('Request body too large (limit 6 MB).'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', (err) => reject(Object.assign(err, { status: 400 })));
  });
}

async function readJson(req, limitBytes) {
  const buf = await readBody(req, limitBytes);
  if (buf.length === 0) return {};
  try {
    const parsed = JSON.parse(buf.toString('utf8'));
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Body must be a JSON object.');
    return parsed;
  } catch {
    throw Object.assign(new Error('Invalid JSON body.'), { status: 400 });
  }
}

function sessionIdFrom(req, body = {}) {
  const raw = body.sessionId || req.headers['x-nexa-session'] || 'default';
  return String(raw).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64) || 'default';
}

function validateFiles(files, { maxFiles = 20, maxFileBytes = 400_000 } = {}) {
  if (!Array.isArray(files) || files.length === 0) throw Object.assign(new Error('At least one file is required.'), { status: 400 });
  if (files.length > maxFiles) throw Object.assign(new Error(`Too many files (limit ${maxFiles}).`), { status: 400 });
  let total = 0;
  const out = [];
  for (const f of files) {
    if (!f || typeof f !== 'object') throw Object.assign(new Error('Each file must be an object with name and content.'), { status: 400 });
    const name = String(f.name || 'untitled.txt').slice(0, 200);
    const content = String(f.content ?? '');
    const bytes = Buffer.byteLength(content);
    total += bytes;
    if (bytes > maxFileBytes) throw Object.assign(new Error(`File "${name}" exceeds the ${Math.round(maxFileBytes / 1000)} KB analysis limit.`), { status: 413 });
    out.push({ name, content });
  }
  if (total > 900_000) throw Object.assign(new Error('Total submitted code exceeds the 900 KB analysis limit.'), { status: 413 });
  return out;
}

// ---------------------------------------------------------------------------
// Synthetic lab target handler (loopback demonstration only)
// ---------------------------------------------------------------------------
const HARDENED_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'none'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'geolocation=(), camera=(), microphone=()',
  'Cache-Control': 'no-store',
};

function labResource(variant, subPath) {
  const hard = variant === 'hardened';
  const baseHeaders = hard ? { ...HARDENED_HEADERS } : { 'X-Powered-By': 'NEXA-Lab-Server/0.1 (synthetic training target)', 'Cache-Control': 'no-store' };
  const p = subPath || '/';
  const html = (title, body) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title></head><body><main>${body}</main></body></html>`;

  if (hard) {
    if (p === '/') {
      return { status: 200, headers: { ...baseHeaders, 'Content-Type': 'text/html; charset=utf-8' }, body: html('NEXA hardened lab', '<h1>Hardened reference lab</h1><p>Synthetic reference target. Development endpoints are not exposed. Session cookies are issued only on <code>/login</code> with HttpOnly, Secure and SameSite=Strict.</p>') };
    }
    if (p === '/login') {
      return {
        status: 200,
        headers: { ...baseHeaders, 'Content-Type': 'text/html; charset=utf-8', 'Set-Cookie': 'session=lab-demo-session-hardened-only; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=900' },
        body: html('NEXA hardened lab login', '<h1>Login (synthetic)</h1><p>This is a static demonstration page. No real authentication is implemented.</p>'),
      };
    }
    return { status: 404, headers: { ...baseHeaders, 'Content-Type': 'text/plain; charset=utf-8' }, body: 'Not found' };
  }

  // Vulnerable synthetic lab
  if (p === '/') {
    return {
      status: 200,
      headers: { ...baseHeaders, 'Content-Type': 'text/html; charset=utf-8', 'Set-Cookie': 'session=lab-demo-session-7f3a; Path=/; Max-Age=3600' },
      body: html('NEXA vulnerable lab', '<h1>Intentionally vulnerable lab app (synthetic)</h1><p>This is a training target. It deliberately omits security headers and sets an insecure demo cookie. All values are synthetic and no real accounts or data exist.</p><p><a href="/lab/vuln/login">Login</a></p>'),
    };
  }
  if (p === '/login') {
    return {
      status: 200,
      headers: { ...baseHeaders, 'Content-Type': 'text/html; charset=utf-8', 'Set-Cookie': 'session=lab-demo-session-7f3a; Path=/; Max-Age=3600' },
      body: html('NEXA vulnerable lab login', '<h1>Login (synthetic)</h1><p>Demo login page. No credentials are accepted or stored; authentication is not implemented in this lab.</p>'),
    };
  }
  if (p === '/.env') {
    return {
      status: 200,
      headers: { ...baseHeaders, 'Content-Type': 'text/plain; charset=utf-8' },
      body: 'APP_ENV=development\nDEBUG=true\nLAB_DB_PASSWORD=lab-demo-only-not-a-real-secret\nAPI_KEY=lab_demo_key_synthetic_only\n# Synthetic lab file — intentionally exposed for the scanner demonstration.\n',
    };
  }
  if (p === '/server-status') {
    return { status: 200, headers: { ...baseHeaders, 'Content-Type': 'text/plain; charset=utf-8' }, body: 'NEXA synthetic lab status page\nuptime_demo=1234s\nrequests_demo=42\n# Intentionally exposed endpoint for local demonstration only.\n' };
  }
  if (p === '/debug') {
    return { status: 200, headers: { ...baseHeaders, 'Content-Type': 'application/json; charset=utf-8' }, body: JSON.stringify({ debug: true, environment: 'synthetic-lab', note: 'Intentionally exposed debug endpoint. No real configuration or secrets.', labOnly: true }) };
  }
  if (p === '/.git/config') {
    return { status: 200, headers: { ...baseHeaders, 'Content-Type': 'text/plain; charset=utf-8' }, body: '[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote "origin"]\n\turl = https://example.invalid/nexa-lab-synthetic-demo.git\n# Synthetic metadata for scanner demonstration only.\n' };
  }
  return { status: 404, headers: { ...baseHeaders, 'Content-Type': 'text/plain; charset=utf-8' }, body: 'Not found' };
}

function serveLab(req, res, pathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return errorJson(res, 405, 'Method not allowed on lab endpoints.');
  const m = pathname.match(/^\/lab\/(vuln|hardened)(\/.*)?$/);
  if (!m) return false;
  const variant = m[1];
  const sub = m[2] || '/';
  const resource = labResource(variant, sub);
  const body = req.method === 'HEAD' ? '' : resource.body;
  res.writeHead(resource.status, { ...resource.headers, 'Content-Length': Buffer.byteLength(resource.body) });
  res.end(body);
  return true;
}

// ---------------------------------------------------------------------------
// Artifact builders (compact views stored in session context)
// ---------------------------------------------------------------------------
function codeArtifact(result, title) {
  return {
    id: result.analysisId,
    kind: 'code',
    title,
    summary: `${result.summary.totalFindings} findings (${result.summary.severityCounts.critical || 0}C/${result.summary.severityCounts.high || 0}H/${result.summary.severityCounts.medium || 0}M/${result.summary.severityCounts.low || 0}L), risk ${result.summary.riskRating}`,
    createdAt: result.generatedAt,
    data: { analysisId: result.analysisId, summary: result.summary, findings: result.findings.slice(0, 80), files: result.files, dependencies: { advisories: result.dependencies.advisories, snapshot: result.dependencies.snapshot?.label }, engine: result.engine.name, limitations: result.engine.limitations },
  };
}

function labArtifact(result) {
  return {
    id: result.analysisId,
    kind: 'lab',
    title: `Lab assessment — ${result.target.label}`,
    summary: `${result.findings.length} findings, ${result.summary.checksFailed}/${result.summary.checksRun} checks failed, risk ${result.summary.riskRating}`,
    createdAt: result.generatedAt,
    data: { analysisId: result.analysisId, target: result.target, summary: result.summary, findings: result.findings.slice(0, 60), checks: result.checks, headerTable: result.headerTable, cookies: result.cookies, engine: result.engine.name, limitations: result.engine.limitations },
  };
}

function networkArtifact(result, title) {
  return {
    id: result.analysisId,
    kind: 'network',
    title: title || 'Network configuration review',
    summary: `${result.findings.length} findings, ${result.summary.checksFailed}/${result.summary.checksRun} checks failed, risk ${result.summary.riskRating}`,
    createdAt: result.generatedAt,
    data: { analysisId: result.analysisId, summary: result.summary, findings: result.findings.slice(0, 80), checks: result.checks, files: result.files, engine: result.engine.name, limitations: result.engine.limitations },
  };
}

function quantumArtifact(result) {
  return {
    id: result.assessmentId,
    kind: 'quantum',
    title: `Quantum crypto assessment — ${result.organisation}`,
    summary: `${result.summary.score}/100 ${result.summary.rating} · ${result.summary.totalAssets} assets · ${result.summary.findingsCount} findings (${result.summary.hndlAssets} HNDL)`,
    createdAt: result.generatedAt,
    data: {
      assessmentId: result.assessmentId,
      organisation: result.organisation,
      inventoryVersion: result.inventoryVersion,
      summary: result.summary,
      findings: result.findings.slice(0, 80),
      assets: result.assets.slice(0, 80),
      migrationPlan: result.migrationPlan,
      unknowns: result.unknowns.slice(0, 40),
      standards: result.standards,
      scope: result.scope,
      limitations: result.limitations,
    },
  };
}

function forensicsArtifact(result) {
  return {
    id: result.analysisId,
    kind: 'forensics',
    title: `Forensic analysis — ${result.evidence.name}`,
    summary: `${result.summary.eventCount} events, ${result.findings.length} findings, SHA-256 ${result.evidence.hashes.sha256.slice(0, 12)}…`,
    createdAt: result.generatedAt,
    data: {
      analysisId: result.analysisId,
      summary: result.summary,
      evidence: { name: result.evidence.name, sizeBytes: result.evidence.sizeBytes, type: result.evidence.type, mime: result.evidence.mime, lineCount: result.evidence.lineCount, hashes: result.evidence.hashes, receivedAt: result.evidence.receivedAt, examiner: result.evidence.examiner },
      findings: result.findings.slice(0, 40),
      timeline: result.timeline.slice(0, 100),
      indicators: result.indicators.slice(0, 40),
      custody: { custodyId: result.custody.custodyId, evidenceId: result.custody.evidenceId, originalModified: false, receivedAt: result.custody.receivedAt, hashes: result.evidence.hashes, integrity: result.custody.integrity, events: result.custody.events },
      engine: result.engine.name,
      limitations: result.engine.limitations,
    },
  };
}

function threatArtifact(result) {
  return {
    id: result.analysisId,
    kind: 'threat',
    title: `Indicator analysis — ${result.indicators.length} indicator${result.indicators.length === 1 ? '' : 's'}`,
    summary: `${result.indicators.length} indicators, ${result.summary.datasetMatches} synthetic dataset match(es), ${result.summary.liveLookupsAttempted} live DNS attempt(s)`,
    createdAt: result.generatedAt,
    data: {
      analysisId: result.analysisId,
      summary: result.summary,
      indicators: result.indicators,
      relationships: result.relationships,
      campaignMatches: result.campaignMatches,
      liveEnrichmentRequested: result.liveEnrichmentRequested,
      dataset: { id: result.dataset.id, name: result.dataset.name, type: result.dataset.type, synthetic: true, disclaimer: result.dataset.disclaimer },
      engine: result.engine.name,
      limitations: result.engine.limitations,
    },
  };
}

function researchArtifact(result) {
  return {
    id: result.researchId,
    kind: 'research',
    title: `Research — ${result.title}`,
    summary: `${result.sources.length} local source(s), confidence ${result.confidence.label}`,
    createdAt: result.createdAt,
    data: { researchId: result.researchId, question: result.question, intent: result.intent?.type, sources: result.sources, confidence: result.confidence, gaps: result.gaps, synthesis: result.synthesis, objectives: result.objectives, savedReportId: result.savedReportId },
  };
}

function buildBaseUrl(req, server) {
  const hostHeader = String(req.headers.host || '');
  const host = hostHeader.split(':')[0].replace(/^\[|\]$/g, '');
  if (hostHeader && isLoopbackHost(host)) return `http://${hostHeader}`;
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 8787;
  return `http://127.0.0.1:${port}`;
}

// ---------------------------------------------------------------------------
// Static dist serving (production preview). Dev uses Vite.
// ---------------------------------------------------------------------------
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.ttf': 'font/ttf',
  '.map': 'application/json',
  '.txt': 'text/plain; charset=utf-8',
};

function serveStatic(req, res, pathname, distDir) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return false;
  if (!fs.existsSync(distDir)) return false;
  let rel = decodeURIComponent(pathname);
  if (rel === '/') rel = '/index.html';
  let filePath = path.resolve(distDir, `.${rel}`);
  if (!filePath.startsWith(path.resolve(distDir) + path.sep) && filePath !== path.resolve(distDir)) return false;
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    // SPA fallback for extensionless non-API routes
    if (path.extname(rel)) return false;
    filePath = path.join(distDir, 'index.html');
    if (!fs.existsSync(filePath)) return false;
  }
  const ext = path.extname(filePath).toLowerCase();
  const body = fs.readFileSync(filePath);
  res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream', 'Content-Length': body.length, 'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=3600' });
  res.end(req.method === 'HEAD' ? undefined : body);
  return true;
}

// ---------------------------------------------------------------------------
// Server factory
// ---------------------------------------------------------------------------
export function createNexaServer({
  store = createStore(),
  distDir = path.join(ROOT, 'dist'),
  enableStatic = true,
  config = getConfig(),
  resolver = undefined,
  fetchImpl = globalThis.fetch,
  websiteIntelligence = null,
  websiteService: injectedWebsiteService = null,
} = {}) {
  let server;
  const websiteService = injectedWebsiteService || createWebsiteLabService({ store, config, resolver, fetchImpl, intelligence: websiteIntelligence });

  async function handle(req, res) {
    const url = new URL(req.url || '/', 'http://localhost');
    const pathname = decodeURIComponent(url.pathname);
    const method = req.method || 'GET';

    // Local lab targets
    if (pathname.startsWith('/lab/')) {
      if (serveLab(req, res, pathname)) return;
      return errorJson(res, 404, 'Unknown lab endpoint.');
    }

    // API routes
    if (pathname.startsWith('/api/')) {
      const sessionId = sessionIdFrom(req);
      try {
        if (method === 'GET' && pathname === '/api/health') {
          const tooling = toolAvailability();
          return json(res, 200, {
            ok: true,
            name: 'NEXA AAI — Advanced Cyber Intelligence Prototype',
            version: '0.1.0',
            time: new Date().toISOString(),
            modelConnected: false,
            reasoningMode: 'deterministic-orchestration',
            tooling: { builtInRuleEngine: SAST_ENGINE_INFO.name, semgrep: tooling.semgrep, externalScannerUsed: false },
            storage: store.stats(),
            websiteLab: { labMode: Boolean(config.websiteLab.labMode), groq: getPublicConfig(config).groq },
            aiDisclosure: AI_DISCLOSURE,
          });
        }

        if (method === 'GET' && pathname === '/api/capabilities') {
          return json(res, 200, {
            capabilities: CAPABILITY_REGISTRY,
            brain: BRAIN_INFO,
            aiDisclosure: AI_DISCLOSURE,
            engines: {
              code: SAST_ENGINE_INFO,
              network: NETWORK_ENGINE_INFO,
              forensics: FORENSICS_ENGINE_INFO,
              threat: THREAT_ENGINE_INFO,
              lab: LAB_ENGINE_INFO,
              research: RESEARCH_ENGINE_INFO,
              incident: INCIDENT_ENGINE_INFO,
              learning: LEARNING_ENGINE_INFO,
              quantum: QUANTUM_ENGINE_INFO,
              autonomy: AUTONOMY_INFO,
            },
            quantum: { standards: PQC_STANDARDS },
            autonomy: { levels: AUTONOMY_LEVELS },
            statusCounts: CAPABILITY_REGISTRY.reduce((acc, c) => ({ ...acc, [c.status]: (acc[c.status] || 0) + 1 }), {}),
            websiteLab: websiteService.getConfigInfo(),
          });
        }

        if (method === 'GET' && pathname === '/api/overview') {
          return json(res, 200, {
            stats: store.stats(),
            capabilities: CAPABILITY_REGISTRY.map(({ id, name, group, status, mode }) => ({ id, name, group, status, mode })),
            modelConnected: false,
            aiDisclosure: AI_DISCLOSURE,
          });
        }

        // ---------------- Samples ----------------
        if (method === 'GET' && pathname === '/api/samples/code') return json(res, 200, { samples: listCodeSamples() });
        if (method === 'GET' && pathname === '/api/samples/network') return json(res, 200, { samples: listNetworkSamples() });
        if (method === 'GET' && pathname === '/api/samples/forensics') return json(res, 200, { samples: listForensicsSamples() });
        if (method === 'GET' && pathname === '/api/samples/lab') return json(res, 200, { variants: LAB_VARIANTS, safety: LAB_ENGINE_INFO.safety });
        if (method === 'GET' && pathname === '/api/samples/quantum') return json(res, 200, { samples: listQuantumSamples(), engine: QUANTUM_ENGINE_INFO, standards: PQC_STANDARDS });

        // ---------------- Quantum cryptographic intelligence (PQC-IE local slice) ----------------
        if (method === 'POST' && pathname === '/api/quantum/assess') {
          const body = await readJson(req, 500_000);
          let inventory = body.inventory;
          let sampleId = null;
          if (!inventory) {
            if (body.sampleId) {
              const sample = getQuantumSample(String(body.sampleId));
              if (!sample) return errorJson(res, 404, 'Quantum inventory sample not found.');
              inventory = sample.inventory;
              sampleId = sample.id;
            } else {
              const first = listQuantumSamples()[0];
              inventory = first.inventory;
              sampleId = first.id;
            }
          }
          const result = assessQuantumInventory({ inventory, organisation: body.organisation });
          const saved = store.addArtifact(sessionIdFrom(req, body), quantumArtifact(result));
          return json(res, 200, { ...result, artifactId: saved.id, sampleId });
        }

        // ---------------- Adaptive autonomy policy (evaluation only; never executes) ----------------
        if (method === 'GET' && pathname === '/api/autonomy/levels') {
          return json(res, 200, { levels: AUTONOMY_LEVELS, actions: AUTONOMY_ACTIONS, engine: AUTONOMY_INFO });
        }
        if (method === 'POST' && pathname === '/api/autonomy/evaluate') {
          const body = await readJson(req, 100_000);
          return json(res, 200, evaluateAutonomyPolicy(body));
        }

        // ---------------- Code analysis ----------------
        if (method === 'POST' && pathname === '/api/analyze/code') {
          const body = await readJson(req);
          let files;
          let title = 'Code analysis';
          let sampleId = null;
          if (body.sampleId) {
            const sample = getCodeSample(String(body.sampleId));
            if (!sample) return errorJson(res, 404, 'Code sample not found.');
            files = validateFiles(sample.files);
            title = `Code analysis — ${sample.title}`;
            sampleId = sample.id;
          } else {
            files = validateFiles(body.files);
            title = `Code analysis — ${files.map((f) => f.name.split('/').pop()).slice(0, 3).join(', ')}${files.length > 3 ? ` +${files.length - 3} more` : ''}`;
          }
          const result = analyzeCode({ files });
          const artifact = codeArtifact(result, title);
          const saved = store.addArtifact(sessionIdFrom(req, body), artifact);
          return json(res, 200, { ...result, artifactId: saved.id, sampleId });
        }

        // ---------------- Lab assessment ----------------
        if (method === 'POST' && pathname === '/api/analyze/lab') {
          const body = await readJson(req);
          const variant = body.target === 'hardened' ? 'hardened' : 'vuln';
          const baseUrl = buildBaseUrl(req, server);
          const result = await scanLab({ baseUrl, variant });
          const artifact = labArtifact(result);
          const saved = store.addArtifact(sessionIdFrom(req, body), artifact);
          return json(res, 200, { ...result, artifactId: saved.id });
        }

        // ---------------- Network analysis ----------------
        if (method === 'POST' && pathname === '/api/analyze/network') {
          const body = await readJson(req);
          let files;
          let title = 'Network configuration review';
          if (body.sampleId) {
            const sample = listNetworkSamples().find((s) => s.id === String(body.sampleId));
            if (!sample) return errorJson(res, 404, 'Network sample not found.');
            files = validateFiles(sample.files);
            title = `Network review — ${sample.title}`;
          } else {
            files = validateFiles(body.files);
            title = `Network review — ${files.map((f) => f.name.split('/').pop()).slice(0, 3).join(', ')}`;
          }
          const result = analyzeNetwork({ files });
          const artifact = networkArtifact(result, title);
          const saved = store.addArtifact(sessionIdFrom(req, body), artifact);
          return json(res, 200, { ...result, artifactId: saved.id });
        }

        // ---------------- Forensics ----------------
        if (method === 'POST' && pathname === '/api/forensics/analyze') {
          const body = await readJson(req, 12_000_000);
          let file = body.file;
          if (body.sampleId) {
            const sample = listForensicsSamples().find((s) => s.id === String(body.sampleId));
            if (!sample) return errorJson(res, 404, 'Forensic sample not found.');
            file = sample.kind === 'binary' ? { name: sample.name, contentBase64: sample.contentBase64 } : { name: sample.name, contentText: sample.contentText };
          }
          if (!file || typeof file !== 'object') return errorJson(res, 400, 'Provide a file ({ name, contentText } or { name, contentBase64 }) or a sampleId.');
          let decodedBytes;
          if (typeof file.contentBase64 === 'string') {
            decodedBytes = Buffer.from(file.contentBase64.replace(/^data:[^;]+;base64,/, ''), 'base64');
          } else {
            decodedBytes = Buffer.from(String(file.contentText ?? ''), 'utf8');
          }
          if (decodedBytes.length === 0) return errorJson(res, 400, 'The supplied evidence file is empty.');
          if (decodedBytes.length > 5_000_000) return errorJson(res, 413, 'Evidence file exceeds the 5 MB prototype limit.');
          const result = analyzeForensics({
            file: typeof file.contentBase64 === 'string' ? { name: file.name, contentBase64: file.contentBase64 } : { name: file.name, contentText: file.contentText },
            caseId: body.caseId,
            examiner: body.examiner,
            note: body.note,
            referenceYear: body.referenceYear,
          });
          store.addCustody(result.custody);
          const artifact = forensicsArtifact(result);
          const saved = store.addArtifact(sessionIdFrom(req, body), artifact);
          return json(res, 200, { ...result, artifactId: saved.id });
        }

        if (method === 'GET' && pathname === '/api/forensics/custody') {
          return json(res, 200, { records: store.listCustody() });
        }

        // ---------------- Threat intel ----------------
        if (method === 'GET' && pathname === '/api/threat/dataset') {
          return json(res, 200, { meta: THREAT_DATASET_META, indicators: THREAT_INDICATORS, relationships: THREAT_RELATIONSHIPS });
        }
        if (method === 'POST' && pathname === '/api/threat/analyze') {
          const body = await readJson(req);
          const result = await analyzeThreatIntel({ text: body.text || '', live: body.live === true });
          const artifact = threatArtifact(result);
          const saved = store.addArtifact(sessionIdFrom(req, body), artifact);
          return json(res, 200, { ...result, artifactId: saved.id });
        }

        // ---------------- Incident response ----------------
        if (method === 'POST' && pathname === '/api/incident/generate') {
          const body = await readJson(req);
          const sid = sessionIdFrom(req, body);
          const session = store.getSession(sid);
          let selectedArtifacts = [];
          if (Array.isArray(body.artifactIds) && body.artifactIds.length > 0) {
            selectedArtifacts = body.artifactIds.map((id) => session.artifacts.find((a) => a.id === id)).filter(Boolean);
          } else {
            selectedArtifacts = session.artifacts.filter((a) => ['code', 'lab', 'network', 'forensics'].includes(a.kind)).slice(0, 3);
          }
          const findings = [];
          for (const a of selectedArtifacts) {
            for (const f of a.data?.findings || []) {
              if (findings.length >= 50) break;
              findings.push({ ...f, source: `${a.title} (${a.id})` });
            }
          }
          if (Array.isArray(body.manualFindings)) {
            for (const mf of body.manualFindings.slice(0, 20)) {
              if (!mf || !mf.title) continue;
              findings.push({ title: String(mf.title).slice(0, 200), severity: ['critical', 'high', 'medium', 'low', 'info'].includes(mf.severity) ? mf.severity : 'medium', category: String(mf.category || 'Analyst-entered finding').slice(0, 80), message: String(mf.detail || '').slice(0, 1000), remediation: String(mf.remediation || '').slice(0, 1000), confidence: 0.6, source: 'Analyst-entered finding' });
            }
          }
          const result = generateIncident(
            {
              title: body.title,
              notes: body.notes,
              severity: body.severity,
              assets: body.assets,
              analyst: body.analyst,
              findings,
              artifacts: selectedArtifacts.map((a) => ({ id: a.id, kind: a.kind, title: a.title, summary: a.summary, data: a.data })),
            },
            { store },
          );
          if (result.error) return errorJson(res, result.status || 400, result.error);
          const artifact = {
            id: result.incidentId,
            kind: 'incident',
            title: `Incident report — ${result.title}`,
            summary: `${result.severity} severity · ${result.evidence.length} evidence items · pending human approval`,
            createdAt: result.createdAt,
            data: { incidentId: result.incidentId, severity: result.severity, savedReportId: result.savedReportId, findingCount: result.evidence.length, humanApprovalStatus: 'pending', sourceArtifacts: result.sourceArtifacts },
          };
          const saved = store.addArtifact(sid, artifact);
          return json(res, 200, { ...result, artifactId: saved.id });
        }

        // ---------------- Research ----------------
        if (method === 'GET' && pathname === '/api/research/references') {
          return json(res, 200, { references: CURATED_REFERENCES, note: 'Curated public references. They are listed for follow-up and are not fetched during research runs.' });
        }
        if (method === 'POST' && pathname === '/api/research/run') {
          const body = await readJson(req);
          const result = runResearch({ question: body.question, store });
          if (result.error) return errorJson(res, result.status || 400, result.error);
          const artifact = researchArtifact(result);
          const saved = store.addArtifact(sessionIdFrom(req, body), artifact);
          return json(res, 200, { ...result, artifactId: saved.id });
        }

        // ---------------- Knowledge ----------------
        if (method === 'GET' && pathname === '/api/knowledge') {
          const q = url.searchParams.get('q') || '';
          const category = url.searchParams.get('category') || 'All';
          const kind = url.searchParams.get('kind') || undefined;
          const entries = store.listKnowledge({ q, category, kind });
          return json(res, 200, { entries, categories: store.knowledgeCategories(), total: store.stats().knowledgeEntries, query: q, category, kind: kind || null });
        }
        if (method === 'GET' && pathname.startsWith('/api/knowledge/')) {
          const id = pathname.slice('/api/knowledge/'.length);
          const entry = store.getKnowledge(id);
          if (!entry) return errorJson(res, 404, 'Knowledge entry not found.');
          return json(res, 200, { entry });
        }
        if (method === 'POST' && pathname === '/api/knowledge') {
          const body = await readJson(req, 500_000);
          const resAdd = store.addKnowledge(body);
          if (resAdd.error) return errorJson(res, 400, resAdd.error);
          return json(res, 201, { entry: resAdd.entry, categories: store.knowledgeCategories() });
        }
        if (method === 'DELETE' && pathname.startsWith('/api/knowledge/')) {
          const id = pathname.slice('/api/knowledge/'.length);
          const resDel = store.deleteKnowledge(id);
          if (resDel.error) return errorJson(res, resDel.status || 400, resDel.error);
          return json(res, 200, { deleted: resDel.removed.id });
        }

        // ---------------- Reports ----------------
        if (method === 'GET' && pathname === '/api/reports') {
          const kind = url.searchParams.get('kind') || undefined;
          return json(res, 200, { reports: store.listReports({ kind }), kinds: ['incident', 'research', 'threat', 'forensics', 'learning', 'website', 'code', 'network', 'lab'] });
        }
        if (method === 'GET' && pathname.startsWith('/api/reports/')) {
          const report = store.getReport(pathname.slice('/api/reports/'.length));
          if (!report) return errorJson(res, 404, 'Report not found.');
          return json(res, 200, { report });
        }
        if (method === 'POST' && pathname === '/api/reports') {
          const body = await readJson(req, 1_000_000);
          if (!body.title || !body.markdown) return errorJson(res, 400, 'Report title and markdown are required.');
          const allowedKinds = ['incident', 'research', 'threat', 'forensics', 'learning', 'website', 'code', 'network', 'lab', 'general'];
          const report = store.addReport({
            kind: allowedKinds.includes(body.kind) ? body.kind : 'general',
            title: body.title,
            summary: body.summary,
            markdown: body.markdown,
            data: body.data,
            createdBy: body.createdBy || 'NEXA workspace',
            tags: body.tags || [],
          });
          return json(res, 201, { report });
        }
        if (method === 'DELETE' && pathname.startsWith('/api/reports/')) {
          const del = store.deleteReport(pathname.slice('/api/reports/'.length));
          if (del.error) return errorJson(res, del.status || 400, del.error);
          return json(res, 200, { deleted: del.removed.id });
        }

        // ---------------- Memory & identity ----------------
        if (method === 'GET' && pathname === '/api/memory/overview') {
          const sid = url.searchParams.get('sessionId') || sessionId;
          return json(res, 200, store.memoryOverview(sid));
        }
        if (method === 'GET' && pathname === '/api/memory/export') {
          const sid = url.searchParams.get('sessionId') || sessionId;
          return json(res, 200, { exportedAt: new Date().toISOString(), type: 'NEXA local memory export', ...store.memoryOverview(sid) });
        }
        if (method === 'GET' && pathname === '/api/memory/sessions') {
          return json(res, 200, { sessions: store.listSessions() });
        }
        if (method === 'POST' && pathname === '/api/memory/settings') {
          const body = await readJson(req);
          const sid = sessionIdFrom(req, body);
          const patch = {};
          if (body.memoryEnabled !== undefined) patch.memoryEnabled = body.memoryEnabled !== false;
          if (body.displayName !== undefined) patch.displayName = body.displayName;
          if (body.interactionStyle !== undefined) patch.interactionStyle = body.interactionStyle;
          if (body.audience !== undefined) patch.audience = body.audience;
          store.updateProfile(sid, patch);
          return json(res, 200, { settings: store.memoryOverview(sid) });
        }
        if (method === 'POST' && pathname === '/api/memory/facts') {
          const body = await readJson(req);
          if (!body.text || !String(body.text).trim()) return errorJson(res, 400, 'Fact text is required.');
          const sid = sessionIdFrom(req, body);
          if (store.getSession(sid).profile.memoryEnabled === false) {
            return errorJson(res, 409, 'Session memory is paused. Resume it in Memory & Identity settings before adding a session fact.');
          }
          const s = store.addFact(sid, String(body.text).trim());
          return json(res, 201, { facts: s.facts || [] });
        }
        if (method === 'DELETE' && pathname === '/api/memory/session') {
          const sid = url.searchParams.get('sessionId') || sessionId;
          store.clearSessionMemory(sid);
          return json(res, 200, { cleared: true, overview: store.memoryOverview(sid) });
        }
        if (method === 'DELETE' && /^\/api\/memory\/facts\/\d+$/.test(pathname)) {
          const index = pathname.split('/').pop();
          const sid = url.searchParams.get('sessionId') || sessionId;
          const result = store.deleteFact(sid, Number(index));
          if (result.error) return errorJson(res, result.status || 400, result.error);
          return json(res, 200, { deleted: result.removed, facts: result.facts });
        }
        if (method === 'DELETE' && pathname.startsWith('/api/memory/artifacts/')) {
          const artifactId = decodeURIComponent(pathname.slice('/api/memory/artifacts/'.length));
          const sid = url.searchParams.get('sessionId') || sessionId;
          const result = store.deleteArtifact(sid, artifactId);
          if (result.error) return errorJson(res, result.status || 400, result.error);
          return json(res, 200, { deleted: result.removed });
        }

        // ---------------- Learning from approved documents ----------------
        if (method === 'GET' && pathname === '/api/learning/documents') {
          const documents = store.listKnowledge({ kind: 'learned-document', limit: 200 });
          return json(res, 200, { documents, count: documents.length, engine: LEARNING_ENGINE_INFO, stats: store.stats() });
        }
        if (method === 'POST' && pathname === '/api/learning/ingest') {
          const body = await readJson(req, 6_000_000);
          const result = ingestDocuments({
            files: body.files,
            approved: body.approved === true,
            store,
            category: body.category,
            tags: body.tags,
            note: body.note,
          });
          if (result.error) return errorJson(res, result.status || 400, result.error);
          return json(res, 200, result);
        }
        if (method === 'POST' && pathname === '/api/learning/compare') {
          const body = await readJson(req);
          const result = compareDocuments({ store, idA: body.idA, idB: body.idB });
          if (result.error) return errorJson(res, result.status || 400, result.error);
          return json(res, 200, result);
        }

        // ---------------- Brain chat ----------------
        if (method === 'POST' && pathname === '/api/brain/chat') {
          const body = await readJson(req, 200_000);
          const result = await handleBrainChat({
            message: body.message,
            sessionId: sessionIdFrom(req, body),
            audience: body.audience,
            style: body.style,
            store,
            websiteService,
            baseUrl: buildBaseUrl(req, server),
          });
          if (result.error) return errorJson(res, result.status || 400, result.error);
          return json(res, 200, result);
        }

        // ---------------- Website Security Intelligence Lab ----------------
        if (method === 'GET' && pathname === '/api/website-lab/config') {
          return json(res, 200, websiteService.getConfigInfo());
        }
        if (method === 'GET' && pathname === '/api/website-lab/assessments') {
          return json(res, 200, { assessments: websiteService.listAssessments(sessionId), config: websiteService.getConfigInfo() });
        }
        if (method === 'POST' && pathname === '/api/website-lab/assessments') {
          const body = await readJson(req, 200_000);
          const assessment = await websiteService.createAssessment({
            input: body.url,
            sessionId: sessionIdFrom(req, body),
            authorisationConfirmed: body.authorisationConfirmed === true,
          });
          return json(res, 202, { assessment });
        }
        if (method === 'GET' && pathname === '/api/website-lab/compare') {
          const a = url.searchParams.get('a') || '';
          const b = url.searchParams.get('b') || '';
          return json(res, 200, websiteService.compareAssessments(a, b, sessionId));
        }
        const wlReport = pathname.match(/^\/api\/website-lab\/assessments\/([^/]+)\/report$/);
        if (method === 'GET' && wlReport) {
          const format = (url.searchParams.get('format') || 'json').toLowerCase();
          const report = await websiteService.getReport(decodeURIComponent(wlReport[1]), sessionId, format);
          res.writeHead(200, {
            'Content-Type': report.contentType,
            'Content-Disposition': `attachment; filename="${report.filename}"`,
            'Content-Length': report.body.length,
            'Cache-Control': 'no-store',
          });
          return res.end(report.body);
        }
        const wlCancel = pathname.match(/^\/api\/website-lab\/assessments\/([^/]+)\/cancel$/);
        if (method === 'POST' && wlCancel) {
          const assessment = websiteService.cancelAssessment(decodeURIComponent(wlCancel[1]), sessionId);
          return json(res, 202, { assessment });
        }
        const wlInterpret = pathname.match(/^\/api\/website-lab\/assessments\/([^/]+)\/interpret$/);
        if (method === 'POST' && wlInterpret) {
          const body = await readJson(req, 50_000);
          const result = await websiteService.interpretAssessment(decodeURIComponent(wlInterpret[1]), sessionId, { force: body.force === true });
          return json(res, 200, result);
        }
        const wlAsk = pathname.match(/^\/api\/website-lab\/assessments\/([^/]+)\/ask$/);
        if (method === 'POST' && wlAsk) {
          const body = await readJson(req, 50_000);
          const result = await websiteService.askAssessment(decodeURIComponent(wlAsk[1]), sessionId, body.question);
          return json(res, 200, result);
        }
        const wlOne = pathname.match(/^\/api\/website-lab\/assessments\/([^/]+)$/);
        if (wlOne && method === 'GET') {
          return json(res, 200, { assessment: websiteService.getAssessment(decodeURIComponent(wlOne[1]), sessionId) });
        }
        if (wlOne && method === 'DELETE') {
          return json(res, 200, { deleted: websiteService.deleteAssessment(decodeURIComponent(wlOne[1]), sessionId) });
        }

        if (method === 'OPTIONS') {
          res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type, X-Nexa-Session', 'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS' });
          return res.end();
        }

        return errorJson(res, 404, `Unknown API route: ${method} ${pathname}`);
      } catch (err) {
        const status = err.status && Number.isInteger(err.status) ? err.status : 500;
        if (status >= 500) console.error('[NEXA API error]', err?.message || err);
        return errorJson(res, status, status >= 500 ? `Internal error: ${err.message}` : err.message, err.code ? { code: err.code } : {});
      }
    }

    if (enableStatic && serveStatic(req, res, pathname, distDir)) return;
    return errorJson(res, 404, 'Not found. Run the Vite dev server for the UI, or build with "npm run build" to serve it from this server.');
  }

  server = http.createServer((req, res) => {
    handle(req, res).catch((err) => {
      console.error('[NEXA fatal handler error]', err);
      if (!res.headersSent) res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Unexpected server error.' }));
    });
  });
  return server;
}
