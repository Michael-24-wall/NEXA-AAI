import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import { normaliseTarget, resolveAndValidate } from './safety.mjs';
import { runWebsiteAssessment, WEBSITE_LIMITATIONS, originForTarget, nowIso } from './websiteScan.mjs';
import { createWebsiteIntelligence } from './interpretation.mjs';
import { buildWebsiteMarkdown, buildWebsiteJsonReport, buildWebsitePdf } from './report.mjs';
import { getPublicConfig } from '../../config.mjs';
import { GROQ_DISCLOSURE } from '../groq.mjs';

function httpError(status, code, message) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  return err;
}

function compactFinding(f) {
  return { id: f.id, ruleId: f.ruleId, title: f.title, severity: f.severity, verification: f.verification, category: f.category, endpoint: f.endpoint, cwe: f.cwe || null, cve: f.cve || null, confidence: f.confidence, explanation: f.explanation, remediation: f.remediation, evidenceSummary: f.evidenceSummary };
}

export function compareAssessments(current, previous) {
  const curr = new Map((current.findings || []).map((f) => [f.id, f]));
  const prev = new Map((previous.findings || []).map((f) => [f.id, f]));
  const newFindings = [...curr.values()].filter((f) => !prev.has(f.id)).map(compactFinding);
  const resolvedFindings = [...prev.values()].filter((f) => !curr.has(f.id)).map(compactFinding);
  const persistingFindings = [...curr.values()].filter((f) => prev.has(f.id)).map(compactFinding);
  const curScore = current.score?.value ?? null;
  const prevScore = previous.score?.value ?? null;
  return {
    previousId: previous.id,
    previousReference: previous.reference,
    previousCompletedAt: previous.completedAt || previous.createdAt,
    currentId: current.id,
    currentReference: current.reference,
    previousScore: prevScore,
    currentScore: curScore,
    scoreDelta: curScore !== null && prevScore !== null ? curScore - prevScore : null,
    sameTarget: Boolean(current.target && previous.target && current.target.hostname === previous.target.hostname && Number(current.target.port) === Number(previous.target.port) && current.environment === previous.environment),
    newFindings,
    resolvedFindings,
    persistingFindings,
    previousSeverityCounts: current.score?.severityCounts ? undefined : null,
    comparedAt: nowIso(),
    note: 'Findings are matched by stable rule/endpoint identifiers. "Resolved" means the check no longer produced that finding; it is not independent confirmation that the underlying issue was fixed.',
  };
}

export function createWebsiteLabService({ store, config, resolver = dns, fetchImpl = globalThis.fetch, intelligence = null } = {}) {
  const w = config.websiteLab;
  const interp = intelligence || createWebsiteIntelligence({ config, fetchImpl });
  const jobs = new Map();
  const activeBySession = new Map();
  const createHistory = new Map();

  function publicAssessment(a) {
    // Return stored assessment; it contains no secrets, cookie values or API keys.
    return a;
  }

  function getOwned(id, sessionId) {
    const a = store.getWebsiteAssessment(String(id || ''), sessionId);
    if (!a) throw httpError(404, 'ASSESSMENT_NOT_FOUND', 'Assessment not found.');
    return a;
  }

  async function runJob(assessment, job) {
    try {
      assessment.status = 'running';
      assessment.startedAt = nowIso();
      assessment.stage = 'target-validation';
      assessment.stageLabel = 'Target validation';
      assessment.progress = 3;
      assessment.progressMessage = 'Starting assessment…';
      store.saveWebsiteAssessment(assessment);
      const result = await runWebsiteAssessment({
        assessment,
        config,
        resolver,
        fetchImpl,
        signal: job.controller.signal,
        isCancelled: () => job.cancelled,
        onProgress: (p) => {
          assessment.stage = p.stage;
          assessment.stageLabel = p.stageLabel;
          assessment.progress = p.progress;
          assessment.progressMessage = p.message;
          assessment.updatedAt = p.timestamp;
          store.saveWebsiteAssessment(assessment);
        },
      });
      Object.assign(assessment, result);
      assessment.updatedAt = nowIso();
      if (result.status === 'completed') {
        assessment.progress = 100;
        assessment.stage = 'complete';
        assessment.stageLabel = 'Complete';
        assessment.progressMessage = 'Assessment complete.';
      } else {
        assessment.stageLabel = result.status === 'cancelled' ? 'Cancelled' : 'Failed';
        assessment.progressMessage = result.error?.message || (result.status === 'cancelled' ? 'Assessment cancelled by user.' : 'Assessment failed.');
      }

      if (result.status === 'completed') {
        // Comparison with the most recent previous completed assessment for the same host/port/environment in this session.
        const previous = store
          .websiteAssessmentsForSession(assessment.sessionId)
          .filter((a) => a.id !== assessment.id && a.status === 'completed' && a.target && assessment.target && a.target.hostname === assessment.target.hostname && Number(a.target.port) === Number(assessment.target.port) && a.environment === assessment.environment)
          .sort((a, b) => String(b.completedAt || '').localeCompare(String(a.completedAt || '')))[0];
        if (previous) assessment.comparison = compareAssessments(assessment, previous);

        // Persist a human-readable report and a session artifact so NEXA/Voice can answer follow-ups about the actual evidence.
        try {
          const markdown = buildWebsiteMarkdown(assessment);
          const report = store.addReport({
            kind: 'website',
            title: `Website Security Assessment — ${assessment.target.hostname} (${assessment.score.value}/100)`,
            summary: `${assessment.score.rating} · ${assessment.findings.length} finding(s) · ${assessment.coverage.percent}% coverage · ${assessment.reference}`,
            markdown,
            data: { assessmentId: assessment.id, reference: assessment.reference, score: assessment.score, findingCount: assessment.findings.length, environment: assessment.environment },
            createdBy: 'NEXA Website Security Intelligence Lab',
            tags: ['website', assessment.score.rating.toLowerCase(), assessment.environment],
          });
          assessment.savedReportId = report.id;
        } catch {
          assessment.savedReportId = null;
        }
        try {
          store.addArtifact(assessment.sessionId, {
            id: assessment.id,
            kind: 'website',
            title: `Website assessment — ${assessment.target.hostname} (${assessment.score.value}/100)`,
            summary: `Score ${assessment.score.value}/100 (${assessment.score.rating}) · ${assessment.findings.length} finding(s) · ${assessment.coverage.percent}% coverage · ${assessment.reference}`,
            createdAt: assessment.completedAt,
            data: {
              assessmentId: assessment.id,
              reference: assessment.reference,
              target: assessment.target,
              environment: assessment.environment,
              score: assessment.score,
              coverage: assessment.coverage,
              checks: assessment.checks,
              comparison: assessment.comparison,
              findings: (assessment.findings || []).slice(0, 40).map(compactFinding),
              technologies: assessment.technologies,
              limitations: assessment.limitations,
            },
          });
        } catch {
          /* memory may be paused; assessment history still exists */
        }
      }
      store.saveWebsiteAssessment(assessment);
    } catch (err) {
      // Defensive catch: runWebsiteAssessment should always resolve, but never leave a job stuck.
      assessment.status = job.cancelled ? 'cancelled' : 'failed';
      assessment.error = job.cancelled ? { code: 'CANCELLED', message: 'Assessment cancelled by the user.' } : { code: err?.code || 'ASSESSMENT_FAILED', message: err?.message || 'Assessment failed.' };
      assessment.completedAt = nowIso();
      assessment.progressMessage = assessment.error.message;
      assessment.stageLabel = assessment.status === 'cancelled' ? 'Cancelled' : 'Failed';
      store.saveWebsiteAssessment(assessment);
    } finally {
      jobs.delete(assessment.id);
      if (activeBySession.get(assessment.sessionId) === assessment.id) activeBySession.delete(assessment.sessionId);
    }
  }

  return {
    config: publicAssessment ? getPublicConfig(config) : null,
    intelligence: interp,

    getConfigInfo() {
      return { ...getPublicConfig(config), groq: { ...getPublicConfig(config).groq, statusDetail: interp.groqStatus.status }, disclosure: GROQ_DISCLOSURE };
    },

    async createAssessment({ input, sessionId, authorisationConfirmed }) {
      if (authorisationConfirmed !== true) throw httpError(400, 'AUTHORISATION_REQUIRED', 'You must confirm that you own this website or have explicit authorisation to assess it.');
      const sid = String(sessionId || 'default');
      const now = Date.now();
      const history = (createHistory.get(sid) || []).filter((t) => now - t < w.rateWindowMs);
      if (history.length >= w.maxAssessmentsPerWindow) throw httpError(429, 'RATE_LIMITED', `Assessment rate limit reached (${w.maxAssessmentsPerWindow} per 10 minutes per session). Try again later.`);
      if (activeBySession.has(sid)) throw httpError(409, 'ASSESSMENT_IN_PROGRESS', 'An assessment is already running in this session. Wait for it to finish or cancel it first.');
      const target = normaliseTarget(input, { labMode: w.labMode, allowedLabPorts: w.allowedLabPorts });
      // Fail fast before creating history if DNS/SSRF policy rejects the target.
      await resolveAndValidate(target, { labMode: w.labMode, resolver });
      history.push(now);
      createHistory.set(sid, history);

      const createdAt = nowIso();
      const id = `ws_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`;
      const compactDate = createdAt.slice(0, 10).replace(/-/g, '');
      const reference = `NEXA-WS-${compactDate}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
      const assessment = {
        id,
        reference,
        sessionId: sid,
        createdAt,
        startedAt: null,
        completedAt: null,
        updatedAt: createdAt,
        status: 'queued',
        stage: 'queued',
        stageLabel: 'Queued',
        progress: 0,
        progressMessage: 'Queued for assessment…',
        environment: w.labMode ? 'local-lab' : 'public',
        target: {
          input: String(input).trim().slice(0, 2000),
          href: target.href,
          origin: originForTarget(target),
          scheme: target.scheme,
          hostname: target.hostname,
          port: target.port,
          path: target.path,
          isLabTarget: Boolean(w.labMode && target.isLabTarget),
          policy: w.labMode ? 'Loopback-only controlled laboratory mode' : 'Public unicast only; SSRF protections active',
        },
        authorisation: { confirmed: true, confirmedAt: createdAt, statement: 'User confirmed ownership or explicit permission to assess this target.' },
        checks: [],
        findings: [],
        technologies: [],
        headers: null,
        cookies: [],
        tls: null,
        dns: null,
        exposure: null,
        redirects: [],
        observations: [],
        limitations: [...WEBSITE_LIMITATIONS],
        coverage: null,
        score: null,
        interpretation: null,
        comparison: null,
        error: null,
        evidenceSummary: '',
        vulnerabilitySnapshot: null,
        savedReportId: null,
        toolVersion: 'website-lab-1.0',
      };
      store.saveWebsiteAssessment(assessment);
      const controller = new AbortController();
      const job = { id, controller, cancelled: false };
      jobs.set(id, job);
      activeBySession.set(sid, id);
      setImmediate(() => runJob(assessment, job));
      return assessment;
    },

    getAssessment(id, sessionId) {
      return getOwned(id, sessionId);
    },

    listAssessments(sessionId) {
      return store.listWebsiteAssessments(String(sessionId || ''));
    },

    cancelAssessment(id, sessionId) {
      const assessment = getOwned(id, sessionId);
      const job = jobs.get(id);
      if (!job) throw httpError(409, 'NOT_RUNNING', `Assessment is not currently running (status: ${assessment.status}).`);
      job.cancelled = true;
      job.controller.abort();
      assessment.progressMessage = 'Cancellation requested…';
      store.saveWebsiteAssessment(assessment);
      return assessment;
    },

    deleteAssessment(id, sessionId) {
      const assessment = getOwned(id, sessionId);
      if (jobs.has(id)) throw httpError(409, 'ASSESSMENT_RUNNING', 'Cancel the running assessment before deleting it.');
      const res = store.deleteWebsiteAssessment(id, sessionId);
      if (res.error) throw httpError(res.status || 404, 'NOT_FOUND', res.error);
      return res.removed;
    },

    compareAssessments(idA, idB, sessionId) {
      if (!idA || !idB) throw httpError(400, 'INVALID_COMPARISON', 'Provide two assessment IDs to compare (a = current, b = previous).');
      if (idA === idB) throw httpError(400, 'INVALID_COMPARISON', 'Choose two different assessments to compare.');
      const a = getOwned(idA, sessionId);
      const b = getOwned(idB, sessionId);
      if (a.status !== 'completed' || b.status !== 'completed') throw httpError(409, 'NOT_COMPLETED', 'Both assessments must be completed before they can be compared.');
      return { current: store.websiteSummary(a), previous: store.websiteSummary(b), ...compareAssessments(a, b) };
    },

    async interpretAssessment(id, sessionId, { force = false } = {}) {
      const assessment = getOwned(id, sessionId);
      if (assessment.status !== 'completed') throw httpError(409, 'NOT_COMPLETED', 'Interpretation requires a completed assessment.');
      if (assessment.interpretation && !force) {
        return { interpretation: assessment.interpretation, groqStatus: interp.groqStatus, disclosure: GROQ_DISCLOSURE };
      }
      const interpretation = await interp.interpret(assessment);
      assessment.interpretation = interpretation;
      assessment.updatedAt = nowIso();
      store.saveWebsiteAssessment(assessment);
      return { interpretation, groqStatus: interp.groqStatus, disclosure: GROQ_DISCLOSURE };
    },

    async askAssessment(id, sessionId, question) {
      const assessment = getOwned(id, sessionId);
      const q = String(question || '').trim().slice(0, 1000);
      if (!q) throw httpError(400, 'QUESTION_REQUIRED', 'Enter a question about this assessment.');
      if (assessment.status !== 'completed') throw httpError(409, 'NOT_COMPLETED', 'Questions can be answered only for a completed assessment.');
      const answer = await interp.answer({ assessment, question: q });
      return { ...answer, assessmentId: assessment.id, reference: assessment.reference, groqStatus: interp.groqStatus };
    },

    async getReport(id, sessionId, format = 'json') {
      const assessment = getOwned(id, sessionId);
      if (assessment.status !== 'completed') throw httpError(409, 'NOT_COMPLETED', 'Reports can be downloaded only for a completed assessment.');
      const generatedAt = nowIso();
      const base = `nexa-website-assessment-${assessment.reference}`;
      if (format === 'md') {
        const markdown = buildWebsiteMarkdown(assessment, { generatedAt });
        return { contentType: 'text/markdown; charset=utf-8', filename: `${base}.md`, body: Buffer.from(markdown, 'utf8') };
      }
      if (format === 'pdf') {
        const pdf = await buildWebsitePdf(assessment, { generatedAt });
        return { contentType: 'application/pdf', filename: `${base}.pdf`, body: pdf };
      }
      if (format === 'json') {
        const json = buildWebsiteJsonReport(assessment, { generatedAt });
        return { contentType: 'application/json; charset=utf-8', filename: `${base}.json`, body: Buffer.from(JSON.stringify(json, null, 2), 'utf8') };
      }
      throw httpError(400, 'UNSUPPORTED_FORMAT', 'Supported report formats are pdf, json and md.');
    },

    /** Used by NEXA Brain to answer website-assessment questions with the latest evidence. */
    async askByAssessmentForBrain({ assessmentId, sessionId, question }) {
      const assessment = getOwned(assessmentId, sessionId);
      if (assessment.status !== 'completed') throw httpError(409, 'NOT_COMPLETED', 'That assessment is not completed.');
      const answer = await interp.answer({ assessment, question });
      return { answer, assessment };
    },
  };
}
