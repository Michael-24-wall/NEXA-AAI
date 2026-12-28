import { uid, nowIso } from './util.mjs';

export const AUTONOMY_INFO = {
  name: 'NEXA adaptive autonomy policy engine (local slice)',
  kind: 'Deterministic risk- and permission-aware policy evaluator',
  description:
    'Evaluates a proposed defensive action against five operating levels (0–4), evidence verification/confidence, severity, impact, asset criticality, essential-service status, reversibility, explicit permission and organisational policy ceiling. It returns an explainable, audit-ready decision and never executes the action.',
  limitations: [
    'Policy evaluation only: no endpoint, network, identity, cloud or AI-agent connector is controlled by this engine.',
    'The evaluator does not verify evidence itself; evidenceVerified/evidenceConfidence are declared inputs from an upstream evidence process.',
    'Thresholds and levels shown here are an initial local policy baseline; real deployments require organisation-specific policy, named approvers, least-privilege permissions and external audit storage.',
    'No action is executed, queued or simulated; consequential operations remain human-governed.',
    'This engine does not replace an enterprise policy engine, workflow approval system or incident-response playbook.',
  ],
};

export const AUTONOMY_LEVELS = [
  { level: 0, id: 'observe', name: 'Observe', behaviour: 'Collect and monitor', example: 'Watch endpoint events', canChangeSystems: false, approval: 'Not required — read-only' },
  { level: 1, id: 'analyse', name: 'Analyse', behaviour: 'Investigate and correlate', example: 'Connect suspicious login and endpoint activity', canChangeSystems: false, approval: 'Not required — read-only' },
  { level: 2, id: 'recommend', name: 'Recommend', behaviour: 'Suggest a response', example: 'Recommend revoking a session', canChangeSystems: false, approval: 'Human decides; advisory only' },
  { level: 3, id: 'controlled-action', name: 'Controlled action', behaviour: 'Execute pre-approved reversible actions', example: 'Isolate a test endpoint under an approved policy', canChangeSystems: true, approval: 'Auto-allowed only when evidence, permission, policy and impact gates pass' },
  { level: 4, id: 'restricted-critical', name: 'Restricted critical action', behaviour: 'Require human approval', example: 'Disable production accounts or change critical network controls', canChangeSystems: true, approval: 'Explicit human approval always required' },
];

export const AUTONOMY_ACTIONS = [
  {
    id: 'collect_endpoint_events',
    title: 'Collect endpoint events',
    description: 'Read-only monitoring of authorised endpoint telemetry.',
    level: 0,
    impact: 'low',
    defaultAssetCriticality: 'moderate',
    reversible: true,
    example: 'Watch endpoint events',
    recoveryPath: 'Stop collection and discard temporary read-only buffers.',
  },
  {
    id: 'correlate_login_endpoint',
    title: 'Correlate login and endpoint activity',
    description: 'Read-only investigation joining identity and endpoint evidence into one timeline.',
    level: 1,
    impact: 'low',
    defaultAssetCriticality: 'moderate',
    reversible: true,
    example: 'Connect suspicious login and endpoint activity',
    recoveryPath: 'Delete derived correlation state; source evidence remains untouched.',
  },
  {
    id: 'recommend_revoke_session',
    title: 'Recommend revoking a session',
    description: 'Produce a recommendation for a human to revoke a session; does not revoke it.',
    level: 2,
    impact: 'moderate',
    defaultAssetCriticality: 'high',
    reversible: true,
    example: 'Recommend revoking a session',
    recoveryPath: 'No system change occurs; a human decides and uses the standard session-revocation/recovery procedure.',
  },
  {
    id: 'isolate_test_endpoint',
    title: 'Isolate a test endpoint',
    description: 'Pre-approved, reversible isolation of a non-production test endpoint.',
    level: 3,
    impact: 'moderate',
    defaultAssetCriticality: 'low',
    reversible: true,
    example: 'Isolate a test endpoint under an approved policy',
    recoveryPath: 'Restore the test endpoint to its previous network profile through the approved isolation playbook.',
  },
  {
    id: 'block_test_network_address',
    title: 'Block a test network address',
    description: 'Pre-approved, reversible block of a test address at a designated control point.',
    level: 3,
    impact: 'moderate',
    defaultAssetCriticality: 'low',
    reversible: true,
    example: 'Block a test address during a controlled exercise',
    recoveryPath: 'Remove the block rule and verify normal test traffic is restored.',
  },
  {
    id: 'isolate_production_endpoint',
    title: 'Isolate a production endpoint',
    description: 'Network isolation of a production endpoint; high-impact and only eligible for approval-gated handling unless risk context is lowered by policy.',
    level: 3,
    impact: 'high',
    defaultAssetCriticality: 'high',
    reversible: true,
    example: 'Isolate a production endpoint with a tested recovery path',
    recoveryPath: 'Restore the endpoint to its approved network profile; verify service and telemetry before releasing the isolation.',
  },
  {
    id: 'disable_production_account',
    title: 'Disable a production account',
    description: 'Disable a production identity; always requires explicit human approval.',
    level: 4,
    impact: 'critical',
    defaultAssetCriticality: 'high',
    reversible: false,
    example: 'Disable production accounts',
    recoveryPath: 'Use the approved break-glass identity process to restore or re-enable the account after review.',
  },
  {
    id: 'change_critical_network_control',
    title: 'Change a critical network control',
    description: 'Modify a critical firewall, routing or segmentation control; always requires explicit human approval.',
    level: 4,
    impact: 'critical',
    defaultAssetCriticality: 'critical',
    reversible: false,
    example: 'Change critical network controls',
    recoveryPath: 'Restore the last known-good configuration from the approved backup and verify connectivity before releasing the change.',
  },
];

const CRITICALITY = new Set(['low', 'moderate', 'high', 'critical']);
const SEVERITIES = new Set(['low', 'medium', 'high', 'critical']);
const OUTCOME_META = {
  allowed: { label: 'Allowed (read-only)', tone: 'safe' },
  recommend: { label: 'Recommendation only', tone: 'blue' },
  'auto-allowed': { label: 'Auto-allowed under policy', tone: 'gold' },
  'approval-required': { label: 'Human approval required', tone: 'gold' },
  denied: { label: 'Denied', tone: 'danger' },
};
const EVIDENCE_AUTO_THRESHOLD = 0.8;

function badRequest(message) {
  return Object.assign(new Error(message), { status: 400 });
}

function clean(value, max = 160) {
  return String(value ?? '')
    .replace(/[\u0000-\u001f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
}

function enumValue(value, allowed, fallback, label) {
  if (value === undefined || value === null || value === '') return fallback;
  const v = clean(value, 40).toLowerCase();
  if (!allowed.has(v)) throw badRequest(`${label} must be one of: ${[...allowed].join(', ')}.`);
  return v;
}

function reason(code, type, message) {
  return { code, type, message };
}

function baseSafeguards(action) {
  return [
    'Evaluate least-privilege permission scope before any future execution.',
    'Record an accountable identity, evidence references, decision and outcome in an audit trail.',
    'Use only an approved playbook; stop on anomalous telemetry and preserve rollback evidence.',
    `Recovery path: ${action.recoveryPath}`,
  ];
}

export function evaluateAutonomyPolicy(raw = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw badRequest('Evaluation input must be a JSON object.');
  const action = AUTONOMY_ACTIONS.find((a) => a.id === raw.actionId);
  if (!action) throw badRequest('Unknown autonomy action. Choose a supported actionId.');

  const confidenceRaw = raw.evidenceConfidence === undefined || raw.evidenceConfidence === null || raw.evidenceConfidence === '' ? 0 : Number(raw.evidenceConfidence);
  if (!Number.isFinite(confidenceRaw) || confidenceRaw < 0 || confidenceRaw > 1) throw badRequest('evidenceConfidence must be a number between 0 and 1.');
  const evidenceConfidence = Math.round(confidenceRaw * 100) / 100;
  const evidenceVerified = raw.evidenceVerified === true;
  const permissionGranted = raw.permissionGranted === true;
  const essentialService = raw.essentialService === true;
  const assetCriticality = enumValue(raw.assetCriticality, CRITICALITY, action.defaultAssetCriticality, 'assetCriticality');
  const incidentSeverity = enumValue(raw.incidentSeverity, SEVERITIES, 'medium', 'incidentSeverity');
  const policyMaxRaw = raw.policyMaxLevel === undefined || raw.policyMaxLevel === null || raw.policyMaxLevel === '' ? 4 : Number(raw.policyMaxLevel);
  if (!Number.isInteger(policyMaxRaw) || policyMaxRaw < 0 || policyMaxRaw > 4) throw badRequest('policyMaxLevel must be an integer from 0 to 4.');
  const policyMaxLevel = policyMaxRaw;
  const actor = clean(raw.actor, 80) || 'local-operator';

  const factors = {
    evidence: { verified: evidenceVerified, confidence: evidenceConfidence, automatedThreshold: EVIDENCE_AUTO_THRESHOLD },
    incidentSeverity,
    potentialImpact: action.impact,
    assetCriticality,
    essentialService,
    permissions: { actionPermissionGranted: permissionGranted },
    reversibility: action.reversible ? 'reversible' : 'irreversible',
    organisationalPolicyMaxLevel: policyMaxLevel,
  };

  const reasons = [];
  let outcome = 'denied';
  let approvedForAutomation = false;
  let requiresApproval = false;

  if (action.level === 0) {
    outcome = 'allowed';
    approvedForAutomation = true;
    reasons.push(reason('READ_ONLY_MONITORING', 'info', 'Level 0 is authorised read-only monitoring; it cannot change the connected system.'));
    reasons.push(reason('EVIDENCE_NOT_GATING', 'info', 'Monitoring may collect raw telemetry before evidence is verified; downstream use must keep verification status explicit.'));
  } else if (action.level === 1) {
    outcome = 'allowed';
    approvedForAutomation = true;
    reasons.push(reason('READ_ONLY_ANALYSIS', 'info', 'Level 1 is read-only investigation and correlation; it cannot change the connected system.'));
    if (!evidenceVerified || evidenceConfidence < 0.8) {
      reasons.push(reason('LEAD_ONLY', 'warning', 'Evidence is unverified or below 0.80 confidence: correlation output must be presented as a lead, not a confirmed conclusion.'));
    } else {
      reasons.push(reason('EVIDENCE_VERIFIED', 'confirm', 'Evidence is declared verified with confidence at or above 0.80.'));
    }
  } else if (action.level === 2) {
    outcome = 'recommend';
    requiresApproval = false;
    reasons.push(reason('ADVISORY_ONLY', 'info', 'Level 2 is advisory: NEXA recommends and a human decides; no action is executed.'));
    if (!evidenceVerified || evidenceConfidence < 0.8) {
      reasons.push(reason('LOW_OR_UNVERIFIED_EVIDENCE', 'warning', 'The recommendation rests on unverified or low-confidence evidence and must state that uncertainty explicitly.'));
    } else {
      reasons.push(reason('EVIDENCE_VERIFIED', 'confirm', 'Evidence is declared verified with confidence at or above 0.80.'));
    }
    if (!permissionGranted) {
      reasons.push(reason('NO_RESPONSE_PERMISSION', 'info', 'No write/response permission is granted: the recommendation can be shown to a human, but the associated action cannot be performed without separate permission.'));
    }
  } else if (action.level === 3) {
    const hardBlockers = [];
    const approvalBlockers = [];
    if (!permissionGranted) hardBlockers.push(reason('PERMISSION_NOT_GRANTED', 'blocker', 'Explicit response permission was not granted for this action.'));
    if (policyMaxLevel < 3) hardBlockers.push(reason('POLICY_CEILING', 'blocker', `Organisational policy maximum level (${policyMaxLevel}) is below Level 3 controlled action.`));
    if (!evidenceVerified) approvalBlockers.push(reason('EVIDENCE_NOT_VERIFIED', 'blocker', 'Controlled action requires verified evidence; a confident prediction is not verified evidence.'));
    if (evidenceConfidence < EVIDENCE_AUTO_THRESHOLD) approvalBlockers.push(reason('LOW_EVIDENCE_CONFIDENCE', 'blocker', `Evidence confidence (${evidenceConfidence.toFixed(2)}) is below the ${EVIDENCE_AUTO_THRESHOLD.toFixed(2)} threshold for automated controlled action.`));
    if (essentialService) approvalBlockers.push(reason('ESSENTIAL_SERVICE', 'blocker', 'The action could affect an essential service; human approval is required.'));
    if (assetCriticality === 'high' || assetCriticality === 'critical') approvalBlockers.push(reason('ASSET_CRITICALITY', 'blocker', `Asset criticality "${assetCriticality}" requires human approval for a controlled action.`));
    if (incidentSeverity === 'critical') approvalBlockers.push(reason('CRITICAL_SEVERITY', 'blocker', 'Incident severity is critical; a named human must approve containment or response.'));
    if (action.impact === 'high' || action.impact === 'critical') approvalBlockers.push(reason('HIGH_POTENTIAL_IMPACT', 'blocker', `Declared potential impact "${action.impact}" is not eligible for automated execution under this policy.`));
    if (!action.reversible) approvalBlockers.push(reason('IRREVERSIBLE', 'blocker', 'Irreversible actions are not eligible for automated controlled action.'));

    if (hardBlockers.length > 0) {
      outcome = 'denied';
      approvedForAutomation = false;
      requiresApproval = false;
      reasons.push(...hardBlockers, ...approvalBlockers);
      reasons.push(reason('HOW_TO_UNBLOCK', 'info', 'Grant scoped permission or adjust policy explicitly, then re-evaluate. Do not bypass this gate in code.'));
    } else if (approvalBlockers.length > 0) {
      outcome = 'approval-required';
      approvedForAutomation = false;
      requiresApproval = true;
      reasons.push(reason('EXPLICIT_PERMISSION', 'confirm', 'Explicit action permission is granted and policy permits Level 3, but at least one automation gate below requires human approval.'));
      reasons.push(...approvalBlockers);
    } else {
      outcome = 'auto-allowed';
      approvedForAutomation = true;
      requiresApproval = false;
      reasons.push(reason('EVIDENCE_GATE_PASSED', 'confirm', `Evidence is verified and confidence ${evidenceConfidence.toFixed(2)} meets the ${EVIDENCE_AUTO_THRESHOLD.toFixed(2)} threshold.`));
      reasons.push(reason('POLICY_GATE_PASSED', 'confirm', 'Explicit permission is granted, organisational policy allows Level 3, the asset is non-critical, the service is not essential and the action is reversible.'));
      reasons.push(reason('NO_EXECUTION_HERE', 'info', 'This evaluator does not execute anything. Only an approved policy/playbook with an accountable identity may perform the action and must log the outcome.'));
    }
  } else if (action.level === 4) {
    if (!permissionGranted) {
      outcome = 'denied';
      approvedForAutomation = false;
      requiresApproval = false;
      reasons.push(reason('PERMISSION_NOT_GRANTED', 'blocker', 'Explicit high-impact permission is not granted; the action cannot proceed even with approval until permission is separately granted.'));
    } else {
      outcome = 'approval-required';
      approvedForAutomation = false;
      requiresApproval = true;
      reasons.push(reason('HUMAN_APPROVAL_MANDATORY', 'blocker', 'Level 4 restricted critical action always requires explicit human approval from an accountable identity, regardless of evidence confidence.'));
      if (policyMaxLevel < 4) reasons.push(reason('POLICY_CEILING_WARNING', 'warning', `Organisational policy maximum level is ${policyMaxLevel}; approval must come from a policy owner with authority to permit this Level 4 action.`));
      if (!evidenceVerified) reasons.push(reason('EVIDENCE_UNVERIFIED', 'warning', 'Evidence is unverified; the approver must review the evidence gaps before approving.'));
      else if (evidenceConfidence < EVIDENCE_AUTO_THRESHOLD) reasons.push(reason('LOW_EVIDENCE_CONFIDENCE', 'warning', `Evidence confidence ${evidenceConfidence.toFixed(2)} is below ${EVIDENCE_AUTO_THRESHOLD.toFixed(2)}; the approver must weigh this uncertainty.`));
      else reasons.push(reason('EVIDENCE_VERIFIED', 'confirm', 'Evidence is declared verified; this removes the evidence warning but never bypasses human approval.'));
      if (assetCriticality === 'critical' || essentialService) reasons.push(reason('CRITICAL_CONTEXT', 'info', 'Critical asset/essential-service context is highlighted for the approver and recovery plan.'));
    }
  }

  const decisionId = uid('aut');
  const generatedAt = nowIso();
  const meta = OUTCOME_META[outcome];
  const auditRecord = {
    decisionId,
    timestamp: generatedAt,
    actor,
    actionId: action.id,
    actionTitle: action.title,
    assignedLevel: action.level,
    outcome,
    approvedForAutomation,
    requiresApproval,
    executed: false,
    factors,
    reasonCodes: reasons.map((r) => r.code),
    recoveryPath: action.recoveryPath,
    policyVersion: 'autonomy-policy-local-v1',
  };

  return {
    evaluationId: decisionId,
    generatedAt,
    engine: AUTONOMY_INFO,
    action: {
      id: action.id,
      title: action.title,
      description: action.description,
      level: action.level,
      impact: action.impact,
      reversible: action.reversible,
      example: action.example,
      recoveryPath: action.recoveryPath,
    },
    outcome,
    outcomeLabel: meta.label,
    outcomeTone: meta.tone,
    assignedLevel: action.level,
    approvedForAutomation,
    requiresApproval,
    advisoryOnly: action.level === 2,
    executed: false,
    execution: { performed: false, note: 'Policy evaluation only — no action was executed, queued or simulated.' },
    factors,
    reasons,
    safeguards: baseSafeguards(action),
    recoveryPath: action.recoveryPath,
    auditRecord,
    limitations: AUTONOMY_INFO.limitations,
    reasoningMode: 'deterministic-policy',
    modelConnected: false,
  };
}
