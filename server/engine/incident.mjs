import { uid, sortFindings } from './util.mjs';

export const INCIDENT_ENGINE_INFO = {
  name: 'NEXA incident response organiser',
  kind: 'Deterministic evidence synthesis and playbook mapping',
  description:
    'Organises supplied findings, analysis artifacts and notes into a structured incident report: overview, evidence with references, severity rationale, potential impact, timeline, containment and recovery recommendations, discussion prompts and a human-approval gate.',
  limitations: [
    'Recommendations are mapped from finding categories using a fixed defensive playbook; they are not tailored legal, regulatory or business-continuity advice.',
    'No external notification, containment action or system change is performed. Every consequential action requires explicit human approval.',
    'The report is only as complete as the evidence supplied to it.',
  ],
};

function highestSeverity(findings) {
  const order = ['critical', 'high', 'medium', 'low', 'info'];
  const present = findings.map((f) => f.severity).filter(Boolean);
  for (const sev of order) if (present.includes(sev)) return sev;
  return null;
}

const IMPACT_MAP = [
  { match: /hardcoded|credential|secret/i, area: 'Credential / secret exposure', why: 'Embedded secrets can be extracted by anyone with source, build or artifact access and reused elsewhere.', confidence: 0.8 },
  { match: /authentication|brute|login|session|cookie|jwt/i, area: 'Unauthorised access to accounts or sessions', why: 'Authentication and session weaknesses can allow impersonation or session hijacking.', confidence: 0.75 },
  { match: /sql injection|command|code execution|deserial|eval|injection|xss|template/i, area: 'Application compromise or data exposure', why: 'Injection and unsafe execution classes can let an attacker read or modify data or run code in the application context.', confidence: 0.78 },
  { match: /persistence|account change|account-change|scheduled|suspicious-execution|privileged command/i, area: 'Persistence and privilege abuse', why: 'Account, scheduled-task or privileged-command activity can establish durable access beyond the initial vector.', confidence: 0.78 },
  { match: /network|firewall|segmentation|exposed|port|container|compose/i, area: 'Lateral movement and expanded attack surface', why: 'Flat networks, exposed administration/data ports and privileged containers make onward movement easier.', confidence: 0.72 },
  { match: /vulnerable dependency|advisory|cve/i, area: 'Exploitation of known vulnerable components', why: 'Outdated components with public advisories can be exploited with publicly available knowledge or tooling.', confidence: 0.7 },
  { match: /tls|crypto|weak hash|certificate/i, area: 'Interception or credential cracking', why: 'Weak transport verification or fast hashing weakens confidentiality and credential resistance.', confidence: 0.7 },
  { match: /misconfig|header|debug|default|cors|path traversal|ssrf/i, area: 'Information disclosure and abuse of misconfiguration', why: 'Exposed debug interfaces, missing headers and permissive request handling increase the impact of other flaws.', confidence: 0.65 },
];

const PLAYBOOK = [
  {
    match: /hardcoded|credential|secret|connection/i,
    immediate: 'Revoke and rotate every secret referenced by the evidence; invalidate sessions/tokens derived from it.',
    shortTerm: 'Remove secrets from source and history, move to a managed secret store with least privilege and audit access.',
  },
  {
    match: /brute|authentication anomaly|auth-failure|web-login|login followed|repeated authentication/i,
    immediate: 'Revoke sessions and rotate credentials/keys for the affected accounts; rate-limit or block the source address at the perimeter after authorisation.',
    shortTerm: 'Enforce phishing-resistant MFA, key-only SSH, account lockout/rate limiting and review all activity from the source address.',
  },
  {
    match: /authentication|jwt|cookie|password compare|hardcoded password|session/i,
    immediate: 'Invalidate active sessions and tokens for affected accounts; verify authentication configuration on the running service.',
    shortTerm: 'Fix token/cookie verification, enforce MFA, migrate to a vetted password KDF and add authenticated negative tests.',
  },
  {
    match: /sql injection|xss|injection|command|eval|code execution|deserial|path traversal|ssrf|open redirect|template/i,
    immediate: 'If there is evidence of successful exploitation (for example HTTP 2xx on an attack), isolate the affected application or enable a targeted blocking rule; preserve logs first.',
    shortTerm: 'Fix the root cause (parameterised queries, output encoding, allowlists, safe deserialisation), add regression tests and review adjacent code paths.',
  },
  {
    match: /persistence|account-change|account change|scheduled-execution|suspicious command|privileged command|uid 0/i,
    immediate: 'Preserve evidence, then disable unauthorised accounts and remove unauthorised scheduled tasks only under incident-commander approval; capture volatile data first where feasible.',
    shortTerm: 'Audit authorised_keys, sudoers, cron/systemd and identity stores; rotate privileged credentials; rebuild compromised hosts from trusted images if execution is confirmed.',
  },
  {
    match: /firewall|network|segmentation|exposed|port|legacy|telnet|ssh/i,
    immediate: 'Restrict the exposed management/database service at the network boundary or disable it, after confirming the change window with the service owner.',
    shortTerm: 'Apply default-deny firewall policy, segment management/data zones, retire legacy cleartext protocols and add change monitoring for firewall rules.',
  },
  {
    match: /container|compose|privileged|host network|docker socket/i,
    immediate: 'Remove privileged mode, host networking and Docker socket mounts from production workloads; rebuild images from reviewed definitions.',
    shortTerm: 'Adopt least-privilege container settings (non-root, cap_drop, read-only, pinned images, internal networks) and scan images in CI.',
  },
  {
    match: /vulnerable dependency|advisory|cve/i,
    immediate: 'Confirm whether the vulnerable component is reachable and exploitable; apply a virtual patch or feature toggle if patching cannot be done immediately.',
    shortTerm: 'Upgrade to the fixed version, rebuild and redeploy, add dependency scanning with a patch SLA and review transitive dependencies.',
  },
  {
    match: /missing security header|cookie|misconfig|debug|tls|weak hash|header/i,
    immediate: 'Remove exposed debug endpoints and enable missing protective headers/cookie flags on the affected service.',
    shortTerm: 'Harden configuration baseline, add header/cookie assertions to automated tests and verify deployed responses.',
  },
];

function normaliseFinding(f, idx) {
  return {
    index: idx + 1,
    id: f.id || `${f.ruleId || 'FINDING'}-${idx + 1}`,
    title: f.title || 'Unnamed finding',
    severity: f.severity || 'medium',
    category: f.category || 'General security finding',
    source: f.source || f.file || 'Supplied evidence',
    file: f.file || null,
    line: f.line || null,
    message: f.message || f.description || '',
    remediation: f.remediation || '',
    confidence: f.confidence ?? null,
  };
}

function parseNotesTimeline(notes) {
  const events = [];
  String(notes || '')
    .split(/\r?\n/)
    .forEach((line, i) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      const m = trimmed.match(/^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)\s+(.*)$/);
      if (m) {
        const dt = new Date(m[1].replace(' ', 'T'));
        if (!Number.isNaN(dt.getTime())) {
          events.push({ timestamp: dt.toISOString(), event: m[2], source: 'Analyst note', approximate: false });
          return;
        }
      }
      events.push({ timestamp: null, event: trimmed, source: 'Analyst note', approximate: true });
    });
  return events;
}

export function generateIncident({ title, notes = '', severity, assets = '', analyst = '', findings = [], artifacts = [] }, { store } = {}) {
  const generatedAt = new Date().toISOString();
  const cleanTitle = String(title || '').trim().slice(0, 180);
  if (!cleanTitle) return { error: 'Incident title is required.', status: 400 };
  const suppliedFindings = Array.isArray(findings) ? findings.slice(0, 60) : [];
  const normalised = sortFindings(suppliedFindings.map(normaliseFinding));
  const directArtifacts = (Array.isArray(artifacts) ? artifacts : []).slice(0, 8);
  const cleanNotes = String(notes || '').trim().slice(0, 4000);
  const cleanAssets = String(assets || '').trim().slice(0, 1000);
  if (normalised.length === 0 && !cleanNotes && !cleanAssets) {
    return { error: 'Provide at least one finding, note or affected asset so the report can be grounded in supplied evidence.', status: 400 };
  }

  const maxSev = highestSeverity(normalised);
  const requestedSev = ['critical', 'high', 'medium', 'low'].includes(String(severity || '').toLowerCase()) ? String(severity).toLowerCase() : null;
  const finalSeverity = requestedSev || maxSev || 'medium';
  let severityRationale;
  if (requestedSev) severityRationale = `Severity "${requestedSev}" was selected by the analyst. Highest structured finding severity is ${maxSev || 'not available'}. Review the rating against business impact and data sensitivity.`;
  else if (maxSev) severityRationale = `Auto-derived as the highest severity among ${normalised.length} supplied finding(s) (${maxSev}). This is an evidence-based starting point, not a business-impact assessment.`;
  else severityRationale = 'No structured findings with severity were supplied; severity defaulted to medium pending analyst triage.';

  const evidence = normalised.map((f) => ({
    evidenceId: `EV-${String(f.index).padStart(2, '0')}`,
    type: 'finding',
    title: f.title,
    severity: f.severity,
    category: f.category,
    source: f.source,
    file: f.file,
    line: f.line,
    detail: f.message,
    confidence: f.confidence,
    remediation: f.remediation,
  }));
  let evCounter = evidence.length;
  for (const art of directArtifacts) {
    evCounter += 1;
    evidence.push({
      evidenceId: `EV-${String(evCounter).padStart(2, '0')}`,
      type: 'analysis-artifact',
      title: art.title,
      severity: 'info',
      category: `Analysis artifact (${art.kind})`,
      source: art.id,
      detail: art.summary || `Analysis artifact of kind "${art.kind}" produced by NEXA during this session.`,
      artifactKind: art.kind,
    });
  }
  if (cleanNotes) {
    evCounter += 1;
    evidence.push({ evidenceId: `EV-${String(evCounter).padStart(2, '0')}`, type: 'analyst-note', title: 'Analyst notes', severity: 'info', category: 'Analyst input', source: 'Incident intake form', detail: cleanNotes });
  }
  if (cleanAssets) {
    evCounter += 1;
    evidence.push({ evidenceId: `EV-${String(evCounter).padStart(2, '0')}`, type: 'asset-scope', title: 'Affected assets / scope', severity: 'info', category: 'Analyst input', source: 'Incident intake form', detail: cleanAssets });
  }

  // Impact
  const impactMap = new Map();
  for (const f of normalised) {
    const hay = `${f.title} ${f.category} ${f.message}`;
    for (const rule of IMPACT_MAP) {
      if (!rule.match.test(hay)) continue;
      const key = rule.area;
      if (!impactMap.has(key)) impactMap.set(key, { area: rule.area, why: rule.why, confidence: rule.confidence, relatedFindings: [] });
      impactMap.get(key).relatedFindings.push(f.title);
    }
  }
  const impactAreas = [...impactMap.values()].map((i) => ({ ...i, relatedFindings: [...new Set(i.relatedFindings)].slice(0, 5) }));
  if (impactAreas.length === 0) impactAreas.push({ area: 'Unassessed impact', why: 'No structured findings were mapped; the potential impact has not been assessed from supplied evidence.', confidence: 0.3, relatedFindings: [] });
  const unknowns = [];
  if (!cleanAssets) unknowns.push('Affected systems, data classification and business criticality were not supplied.');
  if (!normalised.some((f) => f.category?.match(/forensics|authentication anomaly/i))) unknowns.push('No forensic timeline or host telemetry was attached, so the actual scope of compromise is unknown.');
  if (normalised.length === 0) unknowns.push('No structured analysis findings were attached; impact is based only on analyst notes.');
  if (normalised.some((f) => ['low', 'medium'].includes(f.severity))) unknowns.push('Some findings are pattern-based observations that require confirmation in the running environment.');
  unknowns.push('Whether exploitation actually occurred requires correlation with logs and asset owners; the report does not assert compromise without evidence.');

  // Timeline
  const timeline = [];
  for (const art of directArtifacts) {
    const data = art.data || {};
    const forensicsTimeline = data.timeline || [];
    if (Array.isArray(forensicsTimeline) && forensicsTimeline.length) {
      for (const ev of forensicsTimeline) {
        timeline.push({ timestamp: ev.timestamp, event: ev.description || ev.message || 'Forensic event', source: `${art.title} · line ${ev.line}${ev.process ? ` · ${ev.process}` : ''}`, approximate: false, category: ev.category });
      }
    }
    if (data.createdAt && art.kind !== 'forensics') {
      timeline.push({ timestamp: data.createdAt, event: `${art.title} — ${art.summary || 'analysis completed'}`, source: `NEXA ${art.kind} analysis (${art.id})`, approximate: false, generated: true });
    }
  }
  timeline.push(...parseNotesTimeline(cleanNotes));
  if (timeline.length === 0) timeline.push({ timestamp: generatedAt, event: 'Incident report generated from supplied findings.', source: 'NEXA incident organiser', approximate: false, generated: true });
  timeline.sort((a, b) => {
    if (a.timestamp && b.timestamp) return a.timestamp.localeCompare(b.timestamp);
    if (a.timestamp) return -1;
    if (b.timestamp) return 1;
    return 0;
  });
  const timelineMarked = timeline.map((t, i) => ({ seq: i + 1, ...t }));

  // Containment & recovery
  const immediate = [];
  const shortTerm = [];
  const addRec = (list, text, rationale, category) => {
    if (list.some((r) => r.action === text)) return;
    list.push({ action: text, rationale, category, requiresHumanApproval: true, status: 'recommended — not executed' });
  };
  for (const f of normalised) {
    const hay = `${f.title} ${f.category} ${f.message}`;
    for (const pb of PLAYBOOK) {
      if (!pb.match.test(hay)) continue;
      addRec(immediate, pb.immediate, `Mapped from finding "${f.title}" (${f.severity}): ${f.category}.`, f.category);
      addRec(shortTerm, pb.shortTerm, `Prevents recurrence of "${f.title}" once containment is complete.`, f.category);
    }
  }
  addRec(immediate, 'Record the incident in the incident log, assign an incident commander and preserve relevant logs and evidence before making changes.', 'Containment actions can destroy volatile evidence; an accountable owner and preserved timeline are prerequisites.', 'Incident command');
  addRec(immediate, 'Verify the scope of affected accounts, hosts and data with system owners before notifying externally.', 'Scope and notification obligations depend on facts that the supplied evidence alone cannot establish.', 'Assessment');
  addRec(shortTerm, 'Validate that root-cause fixes are deployed to all affected instances and add preventive tests/monitoring for the observed weakness.', 'Point fixes can leave identical exposure in other environments or images.', 'Remediation');
  if (shortTerm.length === 0) addRec(shortTerm, 'Confirm the root cause with the system owner, remediate it and verify the control in the deployed environment.', 'No category-specific playbook matched; general remediation and verification are still required.', 'Remediation');

  const eradicationRecovery = [
    'Identify and fix the underlying weakness (root cause), not only its symptoms; track each fix against the related finding ID.',
    'Where compromise is confirmed, rebuild affected hosts from trusted images/backups, restore only verified data, and validate integrity before reconnecting to the network.',
    'Rotate all credentials, keys and tokens that could have been exposed; invalidate active sessions.',
    'Apply heightened monitoring for recurrence after recovery and define a validation period before closing the incident.',
    normalised.length > 0 ? 'Re-run the relevant NEXA analysis or independent verification on the remediated target and retain the result as closure evidence.' : 'Collect concrete technical evidence (logs, configurations) to validate the analyst notes and reproduce the issue.',
  ];
  if (unknowns.some((u) => /scope|telemetry/i.test(u))) eradicationRecovery.push('Confirm the scope of compromise with endpoint/identity/network telemetry before declaring recovery complete.');

  const lessonsLearned = [
    { prompt: 'Prevention: How did the root cause enter the environment, and which design, code-review, hardening or dependency control should have prevented it?', status: 'Discussion prompt — complete after recovery' },
    { prompt: 'Detection: Was the activity detectable with existing logging and monitoring, and how long did detection take?', status: 'Discussion prompt — complete after recovery' },
    { prompt: 'Response: Did the playbook, roles and communication work as intended? What blocked containment or investigation?', status: 'Discussion prompt — complete after recovery' },
    { prompt: 'Recovery: Were the right backups/images available, and how long did restoration take?', status: 'Discussion prompt — complete after recovery' },
    { prompt: 'Follow-through: What owned, dated actions come out of this incident, and how will they be verified?', status: 'Discussion prompt — complete after recovery' },
  ];

  const humanApproval = {
    required: true,
    status: 'pending',
    note: 'This report is a decision-support draft. No containment, eradication, notification or recovery action has been executed. A named human must review the evidence and approve or reject each recommended action.',
    checklist: [
      { item: 'Evidence and scope validated by the incident commander', status: 'pending' },
      { item: 'Severity and business impact confirmed with system/asset owners', status: 'pending' },
      { item: 'Containment actions authorise/approved (including isolation and blocking)', status: 'pending' },
      { item: 'Evidence preservation confirmed before any disruptive action', status: 'pending' },
      { item: 'Legal/regulatory/privacy notification obligations assessed', status: 'pending' },
      { item: 'Recovery plan, backup integrity and monitoring period approved', status: 'pending' },
      { item: 'Final report and closure sign-off', status: 'pending' },
    ],
    signOff: { name: analyst || '', role: '', date: '', decision: '' },
  };

  const incidentId = `INC-${generatedAt.slice(0, 10).replace(/-/g, '')}-${uid('x').slice(2, 6).toUpperCase()}`;
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of normalised) if (severityCounts[f.severity] !== undefined) severityCounts[f.severity] += 1;

  const overviewParts = [];
  overviewParts.push(`Incident "${cleanTitle}" was organised from ${normalised.length} structured finding(s), ${directArtifacts.length} analysis artifact(s) and ${cleanNotes ? 'analyst notes' : 'no analyst notes'}.`);
  if (impactAreas.length) overviewParts.push(`Potential impact areas identified: ${impactAreas.map((i) => i.area).join('; ')}.`);
  overviewParts.push(`Overall severity is assessed as ${finalSeverity}. ${severityRationale}`);
  overviewParts.push('Status: draft decision-support report pending human review and approval.');
  const overview = {
    summary: overviewParts.join(' '),
    status: 'Draft — pending human review',
    incidentId,
    title: cleanTitle,
    severity: finalSeverity,
    severityRationale,
    createdAt: generatedAt,
    analyst: analyst || 'Unassigned reviewer',
    assets: cleanAssets || null,
    findingCount: normalised.length,
    artifactCount: directArtifacts.length,
    evidenceCount: evidence.length,
    model: 'Deterministic evidence organiser — no external AI model connected',
  };

  // Markdown
  const md = [];
  md.push(`# Incident Report — ${cleanTitle}`);
  md.push('');
  md.push(`**Incident ID:** ${incidentId}  `);
  md.push(`**Generated:** ${generatedAt}  `);
  md.push(`**Status:** ${overview.status}  `);
  md.push(`**Severity:** ${finalSeverity.toUpperCase()} — ${severityRationale}  `);
  md.push(`**Prepared by:** ${analyst || 'Unassigned reviewer (NEXA incident organiser)'}`);
  md.push('');
  md.push('> **Human approval required.** This is a decision-support draft generated from supplied evidence. No containment, eradication, notification or recovery action has been taken. All recommended actions require review and approval by a named human.');
  md.push('');
  md.push('## 1. Incident overview');
  md.push(overviewParts.join(' '));
  if (cleanAssets) md.push(`\n**Affected assets / scope (as supplied):** ${cleanAssets}`);
  md.push('');
  md.push('## 2. Severity assessment');
  md.push(`- **Assessed severity:** ${finalSeverity}`);
  md.push(`- **Rationale:** ${severityRationale}`);
  md.push(`- **Finding severity mix:** ${Object.entries(severityCounts).filter(([, c]) => c > 0).map(([s, c]) => `${c} ${s}`).join(', ') || 'no structured severities supplied'}`);
  md.push('');
  md.push('## 3. Evidence');
  if (evidence.length === 0) md.push('No evidence items were supplied.');
  for (const ev of evidence) {
    md.push(`### ${ev.evidenceId} — ${ev.title} (${ev.severity})`);
    md.push(`- **Type:** ${ev.type}${ev.type === 'finding' ? ` · ${ev.category}` : ''}`);
    md.push(`- **Source reference:** ${ev.file ? `${ev.file}${ev.line ? `:${ev.line}` : ''}` : ev.source}`);
    md.push(`- **Detail:** ${ev.detail || 'No detail supplied.'}`);
    if (ev.confidence !== undefined && ev.confidence !== null) md.push(`- **Confidence:** ${Math.round(ev.confidence * 100)}%`);
    if (ev.remediation) md.push(`- **Suggested remediation:** ${ev.remediation}`);
    md.push('');
  }
  md.push('## 4. Potential impact');
  for (const i of impactAreas) {
    md.push(`- **${i.area}:** ${i.why}${i.relatedFindings.length ? ` Related findings: ${i.relatedFindings.join('; ')}.` : ''}`);
  }
  md.push('\n**Unknowns and limits of this assessment:**');
  for (const u of unknowns) md.push(`- ${u}`);
  md.push('');
  md.push('## 5. Timeline');
  md.push('| # | Time (UTC) | Event | Source |');
  md.push('| --- | --- | --- | --- |');
  for (const t of timelineMarked) {
    md.push(`| ${t.seq} | ${t.timestamp || 'undated (sequence only)'} | ${String(t.event).replace(/\|/g, '\\|')} | ${String(t.source).replace(/\|/g, '\\|')} |`);
  }
  md.push('');
  md.push('## 6. Containment recommendations *(+ human approval required)*');
  md.push('### Immediate');
  for (const r of immediate) md.push(`- [ ] [Requires approval] ${r.action} *(${r.rationale})*`);
  md.push('');
  md.push('### Short-term');
  for (const r of shortTerm) md.push(`- [ ] [Requires approval] ${r.action} *(${r.rationale})*`);
  md.push('');
  md.push('## 7. Eradication and recovery');
  eradicationRecovery.forEach((r, i) => md.push(`${i + 1}. ${r}`));
  md.push('');
  md.push('## 8. Lessons learned — discussion prompts');
  md.push('*These prompts are to be completed with the incident team after recovery; they are not findings.*');
  lessonsLearned.forEach((l) => md.push(`- ${l.prompt}`));
  md.push('');
  md.push('## 9. Human approval and sign-off');
  md.push('Status: **pending**. Every action above is a recommendation only.');
  for (const c of humanApproval.checklist) md.push(`- [ ] ${c.item}`);
  md.push('');
  md.push('Sign-off: ____________________   Role: ____________________   Date: ____________');
  md.push('');
  md.push('---');
  md.push('*Generated by NEXA AAI incident response organiser. Recommendations are mapped deterministically from finding categories and are not a substitute for legal, regulatory or executive decision-making.*');

  const markdown = md.join('\n');
  const result = {
    incidentId,
    createdAt: generatedAt,
    title: cleanTitle,
    overview,
    severity: finalSeverity,
    severityRationale,
    severityCounts,
    evidence,
    impact: { areas: impactAreas, unknowns },
    timeline: timelineMarked,
    containment: { immediate, shortTerm, allRequireHumanApproval: true },
    eradicationRecovery,
    lessonsLearned,
    humanApproval,
    markdown,
    sourceArtifacts: directArtifacts.map((a) => ({ id: a.id, kind: a.kind, title: a.title })),
    reasoningMode: 'deterministic-evidence-organiser',
    engine: INCIDENT_ENGINE_INFO,
  };
  if (store) {
    const saved = store.addReport({
      kind: 'incident',
      title: `Incident: ${cleanTitle}`,
      summary: `${finalSeverity} severity · ${normalised.length} finding(s) · ${evidence.length} evidence item(s) · pending human approval`,
      markdown,
      data: { incidentId, severity: finalSeverity, findingCount: normalised.length, evidenceCount: evidence.length, humanApprovalStatus: 'pending', sourceArtifacts: result.sourceArtifacts },
      tags: ['incident', finalSeverity, 'draft'],
      createdBy: analyst || 'NEXA',
    });
    result.savedReportId = saved.id;
  }
  return result;
}
