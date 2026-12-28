import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createStore } from '../server/store.mjs';
import { createNexaServer } from '../server/app.mjs';
import { buildConfig } from '../server/config.mjs';
import { classifyAlgorithm, assessQuantumInventory, QUANTUM_ENGINE_INFO } from '../server/engine/quantum.mjs';
import { getQuantumSample, listQuantumSamples } from '../server/data/quantumSamples.mjs';
import { evaluateAutonomyPolicy, AUTONOMY_LEVELS, AUTONOMY_ACTIONS } from '../server/engine/autonomy.mjs';

const BASE_ENV = { GROQ_API_KEY: 'unit-test-key-not-real', GROQ_MODEL: 'openai/gpt-oss-120b', NEXA_GROQ_ENABLED: 'false', WHISPER_SIZE: 'small' };

async function withApp(fn, { env = {}, fetchImpl } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexa-qa-'));
  const store = createStore({ dataDir: dir });
  const config = buildConfig({ ...BASE_ENV, ...env });
  const server = createNexaServer({ store, config, enableStatic: false, fetchImpl });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const req = async (method, p, { body, session = 'qa-session' } = {}) => {
    const headers = { 'x-nexa-session': session };
    if (body !== undefined) headers['content-type'] = 'application/json';
    const res = await fetch(base + p, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = null; }
    return { status: res.status, data, text };
  };
  try {
    return await fn({ req, store, base });
  } finally {
    await new Promise((r) => server.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function minimalAsset(overrides = {}) {
  return {
    id: 'a1',
    asset: 'Test TLS service',
    category: 'tls',
    algorithm: 'RSA-2048',
    usage: 'key-exchange',
    exposure: 'internet',
    dataSensitivity: 'high',
    retentionYears: 12,
    agility: 'configurable',
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// 1. PQC-IE classifier
// ---------------------------------------------------------------------------
test('PQC classifier maps classical, symmetric/hash, hybrid and FIPS 203/204/205 algorithms', () => {
  const rsa = classifyAlgorithm('RSA-2048');
  assert.equal(rsa.quantumStatus, 'quantum-vulnerable');
  assert.equal(rsa.key, 'rsa');
  assert.equal(classifyAlgorithm('RS256').key, 'rsa');
  assert.equal(classifyAlgorithm('ECDSA P-256').quantumStatus, 'quantum-vulnerable');
  assert.equal(classifyAlgorithm('ES256').quantumStatus, 'quantum-vulnerable');
  assert.equal(classifyAlgorithm('DH group 14').quantumStatus, 'quantum-vulnerable');
  assert.equal(classifyAlgorithm('Ed25519').key, 'classical-signature');

  const hybrid = classifyAlgorithm('X25519MLKEM768');
  assert.equal(hybrid.quantumStatus, 'hybrid-ready');
  assert.match(hybrid.pqcStandard, /FIPS 203/);
  const hybridSig = classifyAlgorithm('ECDSA-P256+ML-DSA-65');
  assert.equal(hybridSig.quantumStatus, 'hybrid-ready');
  assert.match(hybridSig.pqcStandard, /FIPS 204/);

  const mlkem = classifyAlgorithm('ML-KEM-768');
  assert.equal(mlkem.quantumStatus, 'pqc-ready');
  assert.match(mlkem.pqcStandard, /FIPS 203/);
  const mldsa = classifyAlgorithm('ML-DSA-65');
  assert.equal(mldsa.quantumStatus, 'pqc-ready');
  assert.match(mldsa.pqcStandard, /FIPS 204/);
  const slh = classifyAlgorithm('SLH-DSA-SHA2-128f');
  assert.equal(slh.quantumStatus, 'pqc-ready');
  assert.match(slh.pqcStandard, /FIPS 205/);
  const kyber = classifyAlgorithm('Kyber-768');
  assert.equal(kyber.quantumStatus, 'pre-standard');

  assert.equal(classifyAlgorithm('AES-256-GCM').quantumStatus, 'quantum-resistant');
  assert.equal(classifyAlgorithm('AES-128-GCM').quantumStatus, 'conditionally-resistant');
  assert.equal(classifyAlgorithm('AES-128-GCM').key, 'symmetric-margin');
  assert.equal(classifyAlgorithm('SHA-384').quantumStatus, 'quantum-resistant');
  assert.equal(classifyAlgorithm('SHA-1').quantumStatus, 'not-recommended');
  assert.equal(classifyAlgorithm('3DES').quantumStatus, 'not-recommended');
  assert.equal(classifyAlgorithm('MysteryCipher9000').quantumStatus, 'unknown');
});

// ---------------------------------------------------------------------------
// 2. Inventory validation and secret rejection
// ---------------------------------------------------------------------------
test('quantum inventory validation rejects private key material and invalid inputs without echoing secrets', () => {
  const sample = getQuantumSample('legacy-finance').inventory;
  const withPrivateKey = { ...sample, assets: [{ ...sample.assets[0], privateKey: 'SUPER-SECRET-PRIVATE-KEY-VALUE' }] };
  assert.throws(
    () => assessQuantumInventory({ inventory: withPrivateKey }),
    (err) => err.status === 400 && /private key material/i.test(err.message) && !err.message.includes('SUPER-SECRET'),
  );
  const withPem = { ...sample, assets: [{ ...sample.assets[0] }, { ...sample.assets[1], notes: '-----BEGIN PRIVATE KEY-----\nABCMOCK\n-----END PRIVATE KEY-----' }] };
  assert.throws(() => assessQuantumInventory({ inventory: withPem }), (err) => err.status === 400 && /private key/i.test(err.message));
  const withPassphrase = { ...sample, assets: [{ ...sample.assets[0], passphrase: 'mock-secret-passphrase' }] };
  assert.throws(() => assessQuantumInventory({ inventory: withPassphrase }), (err) => err.status === 400 && !err.message.includes('mock-secret'));
  assert.throws(() => assessQuantumInventory({ inventory: { assets: [] } }), (err) => err.status === 400);
  assert.throws(() => assessQuantumInventory({ inventory: { assets: Array.from({ length: 201 }, (_, i) => minimalAsset({ id: `a${i}` })) } }), (err) => err.status === 400 && /200/.test(err.message));
  assert.throws(() => assessQuantumInventory({ inventory: { assets: [minimalAsset({ retentionYears: 150 })] } }), (err) => err.status === 400 && /retentionYears/.test(err.message));
  assert.throws(() => assessQuantumInventory({ inventory: { assets: [minimalAsset({ algorithm: '' })] } }), (err) => err.status === 400 && /algorithm/.test(err.message));
  assert.throws(() => assessQuantumInventory({ inventory: { assets: [minimalAsset({ category: 'made-up' })] } }), (err) => err.status === 400 && /category/.test(err.message));
});

// ---------------------------------------------------------------------------
// 3. Sample assessments and deterministic scoring/migration
// ---------------------------------------------------------------------------
test('legacy finance sample produces HNDL, signature, symmetric/hash and agility findings with a migration plan', () => {
  const sample = getQuantumSample('legacy-finance');
  const r = assessQuantumInventory({ inventory: sample.inventory });
  assert.equal(r.engine, QUANTUM_ENGINE_INFO);
  assert.equal(r.scope.liveDiscovery, false);
  assert.equal(r.scope.privateKeysCollected, false);
  assert.equal(r.scope.cryptographyChanged, false);
  assert.equal(r.summary.totalAssets, 6);
  assert.equal(r.summary.quantumVulnerableAssets, 4); // edge RSA, vpn DH, token RS256, code ECDSA
  assert.equal(r.summary.hndlAssets, 2); // edge TLS + VPN key exchange
  assert.equal(r.summary.hardcodedAssets, 2); // vpn, token
  assert.equal(r.summary.score, 22); // 100 - 22 critical - 5*high(12) - 2*medium(5) = 22
  assert.equal(r.summary.rating, 'High exposure');
  const byRule = (rule) => r.findings.filter((f) => f.ruleId === rule);
  assert.equal(byRule('PQC-HNDL-EXPOSURE').length, 2);
  const edge = byRule('PQC-HNDL-EXPOSURE').find((f) => f.assetId === 'edge-tls');
  assert.equal(edge.severity, 'critical');
  assert.equal(edge.verification, 'ASSESSED FROM INVENTORY');
  assert.ok(edge.evidence.some((e) => e.assetId === 'edge-tls' && e.field === 'algorithm'));
  const vpn = byRule('PQC-HNDL-EXPOSURE').find((f) => f.assetId === 'vpn-ipsec');
  assert.equal(vpn.severity, 'high');
  assert.equal(byRule('PQC-SIGNATURE-VULNERABLE').length, 2); // token RS256 + code-signing ECDSA
  assert.equal(byRule('PQC-SYMMETRIC-MARGIN').length, 1); // card archive AES-128
  assert.equal(byRule('PQC-DEPRECATED-HASH').length, 1); // SHA-1
  assert.equal(byRule('PQC-AGILITY-HARDCODED').length, 2);
  assert.ok(r.migrationPlan.some((p) => /harvest-now-decrypt-later/i.test(p.title) && p.priority === 'now' && p.assetIds.includes('edge-tls')));
  assert.ok(r.migrationPlan.some((p) => /signatures/i.test(p.title) && p.assetIds.includes('token-signing')));
  assert.ok(r.migrationPlan.every((p) => p.ownerApprovalRequired === true));
  const serialized = JSON.stringify(r);
  assert.equal(serialized.includes('BEGIN PRIVATE KEY'), false);
});

test('hybrid pilot and PQC-ready reference show progressively better readiness; ordering is deterministic', () => {
  const legacy = assessQuantumInventory({ inventory: getQuantumSample('legacy-finance').inventory });
  const hybrid = assessQuantumInventory({ inventory: getQuantumSample('hybrid-pilot').inventory });
  const ready = assessQuantumInventory({ inventory: getQuantumSample('pqc-ready-reference').inventory });

  assert.equal(hybrid.summary.totalAssets, 6);
  assert.equal(hybrid.summary.pqcReadyAssets, 3); // service-mesh, firmware, root
  assert.equal(hybrid.summary.hybridReadyAssets, 1); // public TLS
  assert.equal(hybrid.summary.quantumVulnerableAssets, 1); // legacy RS256
  assert.equal(hybrid.summary.hndlAssets, 0); // RS256 is a partner token signer, not confidentiality
  assert.equal(hybrid.summary.score, 78); // 100 - high(12) - 2*medium(5)
  assert.equal(hybrid.summary.rating, 'Transitioning');
  assert.deepEqual(hybrid.findings.map((f) => f.ruleId).sort(), ['PQC-AGILITY-HARDCODED', 'PQC-AGILITY-HARDCODED', 'PQC-SIGNATURE-VULNERABLE']);
  assert.ok(hybrid.findings.some((f) => f.assetId === 'legacy-jwt'));
  assert.ok(hybrid.migrationPlan.some((p) => /Build cryptographic agility/i.test(p.title) && p.assetIds.includes('legacy-jwt')));

  assert.equal(ready.summary.totalAssets, 6);
  assert.equal(ready.summary.pqcReadyAssets, 3);
  assert.equal(ready.summary.hybridReadyAssets, 1);
  assert.equal(ready.summary.quantumVulnerableAssets, 0);
  assert.equal(ready.findings.length, 0);
  assert.equal(ready.summary.score, 100);
  assert.equal(ready.summary.rating, 'Quantum-ready');
  assert.ok(ready.migrationPlan.length >= 1);

  assert.ok(legacy.summary.score < hybrid.summary.score && hybrid.summary.score < ready.summary.score);
  assert.equal(legacy.summary.score, assessQuantumInventory({ inventory: getQuantumSample('legacy-finance').inventory }).summary.score);
  assert.equal(listQuantumSamples().length, 3);
});

test('custom inventory edge cases: unknown algorithm, pre-standard PQC and short-lived AES-128', () => {
  const unknown = assessQuantumInventory({
    inventory: { organization: 'Edge Lab', assets: [minimalAsset({ id: 'u1', algorithm: 'CustomEnigma-42', category: 'application', exposure: 'internal', dataSensitivity: 'low', retentionYears: 1 })] },
  });
  assert.equal(unknown.summary.unknownAssets, 1);
  assert.equal(unknown.findings[0].ruleId, 'PQC-INVENTORY-UNKNOWN');
  assert.equal(unknown.findings[0].severity, 'low');
  assert.ok(unknown.unknowns.some((u) => u.assetId === 'u1' && /could not be classified/i.test(u.issue)));

  const kyber = assessQuantumInventory({
    inventory: { assets: [minimalAsset({ id: 'k1', algorithm: 'Kyber-768', category: 'key-exchange', exposure: 'internal', dataSensitivity: 'moderate', retentionYears: 2 })] },
  });
  assert.ok(kyber.findings.some((f) => f.ruleId === 'PQC-PRE-STANDARD'));

  const shortAes = assessQuantumInventory({
    inventory: { assets: [minimalAsset({ id: 's1', algorithm: 'AES-128-GCM', category: 'data-at-rest', usage: 'encryption', exposure: 'internal', dataSensitivity: 'low', retentionYears: 2 })] },
  });
  assert.equal(shortAes.findings.length, 0);

  const sigOnly = assessQuantumInventory({
    inventory: { assets: [minimalAsset({ id: 'sig1', algorithm: 'RSA-3072', category: 'signature', usage: 'signature', exposure: 'internal', dataSensitivity: 'low', retentionYears: 2 })] },
  });
  assert.ok(sigOnly.findings.some((f) => f.ruleId === 'PQC-SIGNATURE-VULNERABLE'));
  assert.equal(sigOnly.summary.hndlAssets, 0);
});

// ---------------------------------------------------------------------------
// 4. Adaptive autonomy policy evaluator
// ---------------------------------------------------------------------------
test('autonomy catalog has five levels and evaluates read-only, advisory and controlled actions accurately', () => {
  assert.deepEqual(AUTONOMY_LEVELS.map((l) => l.level), [0, 1, 2, 3, 4]);
  assert.equal(AUTONOMY_ACTIONS.length, 8);

  const observe = evaluateAutonomyPolicy({ actionId: 'collect_endpoint_events' });
  assert.equal(observe.outcome, 'allowed');
  assert.equal(observe.assignedLevel, 0);
  assert.equal(observe.approvedForAutomation, true);
  assert.equal(observe.executed, false);
  assert.equal(observe.auditRecord.executed, false);

  const correlateUnverified = evaluateAutonomyPolicy({ actionId: 'correlate_login_endpoint', evidenceConfidence: 0.3, evidenceVerified: false });
  assert.equal(correlateUnverified.outcome, 'allowed');
  assert.ok(correlateUnverified.reasons.some((r) => r.code === 'LEAD_ONLY' && r.type === 'warning'));

  const recommend = evaluateAutonomyPolicy({ actionId: 'recommend_revoke_session', evidenceConfidence: 0.4, evidenceVerified: false, permissionGranted: false });
  assert.equal(recommend.outcome, 'recommend');
  assert.equal(recommend.advisoryOnly, true);
  assert.equal(recommend.approvedForAutomation, false);
  assert.equal(recommend.executed, false);
  assert.ok(recommend.reasons.some((r) => r.code === 'LOW_OR_UNVERIFIED_EVIDENCE'));

  const auto = evaluateAutonomyPolicy({
    actionId: 'isolate_test_endpoint',
    evidenceConfidence: 0.86,
    evidenceVerified: true,
    permissionGranted: true,
    essentialService: false,
    assetCriticality: 'low',
    incidentSeverity: 'high',
    policyMaxLevel: 4,
    actor: 'soc-lead@example.test',
  });
  assert.equal(auto.outcome, 'auto-allowed');
  assert.equal(auto.outcomeLabel, 'Auto-allowed under policy');
  assert.equal(auto.approvedForAutomation, true);
  assert.equal(auto.requiresApproval, false);
  assert.equal(auto.executed, false);
  assert.equal(auto.auditRecord.actor, 'soc-lead@example.test');
  assert.equal(auto.auditRecord.executed, false);
  assert.ok(auto.reasons.some((r) => r.code === 'EVIDENCE_GATE_PASSED'));
  assert.ok(auto.reasons.some((r) => r.code === 'POLICY_GATE_PASSED'));
  assert.ok(auto.reasons.some((r) => r.code === 'NO_EXECUTION_HERE'));
  assert.ok(auto.safeguards.some((s) => /Recovery path/i.test(s)));

  const blockedCases = [
    [{ evidenceVerified: false, evidenceConfidence: 0.99 }, 'approval-required', 'EVIDENCE_NOT_VERIFIED'],
    [{ evidenceVerified: true, evidenceConfidence: 0.79 }, 'approval-required', 'LOW_EVIDENCE_CONFIDENCE'],
    [{ permissionGranted: false }, 'denied', 'PERMISSION_NOT_GRANTED'],
    [{ policyMaxLevel: 2 }, 'denied', 'POLICY_CEILING'],
    [{ essentialService: true }, 'approval-required', 'ESSENTIAL_SERVICE'],
    [{ assetCriticality: 'high' }, 'approval-required', 'ASSET_CRITICALITY'],
    [{ incidentSeverity: 'critical' }, 'approval-required', 'CRITICAL_SEVERITY'],
  ];
  for (const [overrides, expectedOutcome, expectedCode] of blockedCases) {
    const baseInput = {
      actionId: 'isolate_test_endpoint',
      evidenceConfidence: 0.9,
      evidenceVerified: true,
      permissionGranted: true,
      essentialService: false,
      assetCriticality: 'low',
      incidentSeverity: 'high',
      policyMaxLevel: 4,
      ...overrides,
    };
    const r = evaluateAutonomyPolicy(baseInput);
    assert.equal(r.outcome, expectedOutcome, `${expectedCode} should yield ${expectedOutcome}`);
    assert.equal(r.approvedForAutomation, false, `${expectedCode} must not be auto-approved`);
    assert.equal(r.executed, false);
    assert.ok(r.reasons.some((x) => x.code === expectedCode), `expected reason ${expectedCode}`);
    if (expectedOutcome === 'approval-required') assert.equal(r.requiresApproval, true);
  }
});

test('autonomy Level 4 actions always require human approval and production isolation is gated', () => {
  const disable = evaluateAutonomyPolicy({
    actionId: 'disable_production_account',
    evidenceConfidence: 1,
    evidenceVerified: true,
    permissionGranted: true,
    essentialService: false,
    assetCriticality: 'low',
    incidentSeverity: 'low',
    policyMaxLevel: 4,
  });
  assert.equal(disable.outcome, 'approval-required');
  assert.equal(disable.assignedLevel, 4);
  assert.equal(disable.approvedForAutomation, false);
  assert.equal(disable.requiresApproval, true);
  assert.equal(disable.executed, false);
  assert.ok(disable.reasons.some((r) => r.code === 'HUMAN_APPROVAL_MANDATORY'));

  const disableNoPermission = evaluateAutonomyPolicy({ actionId: 'disable_production_account', evidenceVerified: true, evidenceConfidence: 1, permissionGranted: false });
  assert.equal(disableNoPermission.outcome, 'denied');
  assert.equal(disableNoPermission.approvedForAutomation, false);

  const prod = evaluateAutonomyPolicy({ actionId: 'isolate_production_endpoint', evidenceConfidence: 0.95, evidenceVerified: true, permissionGranted: true, policyMaxLevel: 4 });
  assert.equal(prod.outcome, 'approval-required');
  assert.equal(prod.approvedForAutomation, false);
  assert.ok(prod.reasons.some((r) => ['HIGH_POTENTIAL_IMPACT', 'ASSET_CRITICALITY'].includes(r.code)));

  const changeControl = evaluateAutonomyPolicy({ actionId: 'change_critical_network_control', evidenceVerified: true, evidenceConfidence: 0.99, permissionGranted: true, policyMaxLevel: 4 });
  assert.equal(changeControl.outcome, 'approval-required');

  assert.throws(() => evaluateAutonomyPolicy({ actionId: 'made-up-action' }), (err) => err.status === 400 && /Unknown autonomy action/.test(err.message));
  assert.throws(() => evaluateAutonomyPolicy({ actionId: 'isolate_test_endpoint', evidenceConfidence: 1.2 }), (err) => err.status === 400 && /evidenceConfidence/.test(err.message));
  assert.throws(() => evaluateAutonomyPolicy({ actionId: 'isolate_test_endpoint', policyMaxLevel: 5 }), (err) => err.status === 400 && /policyMaxLevel/.test(err.message));
  assert.throws(() => evaluateAutonomyPolicy({ actionId: 'isolate_test_endpoint', assetCriticality: 'extreme' }), (err) => err.status === 400 && /assetCriticality/.test(err.message));
});

// ---------------------------------------------------------------------------
// 5. API + unified brain integration
// ---------------------------------------------------------------------------
test('quantum and autonomy APIs, brain routing, artifacts and follow-up explanations work through the server', async () => {
  let outbound = 0;
  const spyFetch = async () => {
    outbound += 1;
    throw new Error('No outbound fetch expected for deterministic quantum/autonomy requests.');
  };
  await withApp(async ({ req }) => {
    const samples = await req('GET', '/api/samples/quantum');
    assert.equal(samples.status, 200);
    assert.equal(samples.data.samples.length, 3);
    assert.equal(samples.data.standards.length, 3);
    assert.equal(samples.data.engine.name, QUANTUM_ENGINE_INFO.name);

    const caps = await req('GET', '/api/capabilities');
    assert.ok(caps.data.capabilities.some((c) => c.id === 'quantum_security' && c.status === 'implemented'));
    assert.ok(caps.data.capabilities.some((c) => c.id === 'adaptive_autonomy' && c.status === 'implemented'));
    assert.ok(caps.data.engines.quantum && caps.data.engines.autonomy);
    assert.ok(caps.data.capabilities.find((c) => c.id === 'autonomous_actions').status === 'not-implemented');

    const legacy = await req('POST', '/api/quantum/assess', { body: { sampleId: 'legacy-finance' } });
    assert.equal(legacy.status, 200);
    assert.equal(legacy.data.sampleId, 'legacy-finance');
    assert.equal(legacy.data.summary.rating, 'High exposure');
    assert.ok(legacy.data.artifactId);
    assert.equal(legacy.data.findings.some((f) => f.ruleId === 'PQC-HNDL-EXPOSURE'), true);

    const custom = await req('POST', '/api/quantum/assess', {
      body: { inventory: { organization: 'API Test', assets: [minimalAsset({ id: 'api-1', algorithm: 'ML-KEM-768', category: 'key-exchange', dataSensitivity: 'moderate', retentionYears: 5 })] } },
    });
    assert.equal(custom.status, 200);
    assert.equal(custom.data.summary.score, 100);
    assert.equal(custom.data.summary.pqcReadyAssets, 1);

    const secretRejected = await req('POST', '/api/quantum/assess', { body: { inventory: { assets: [minimalAsset({ privateKey: 'DO-NOT-ECHO-ME' })] } } });
    assert.equal(secretRejected.status, 400);
    assert.match(secretRejected.data.error, /private key material/i);
    assert.equal(secretRejected.text.includes('DO-NOT-ECHO-ME'), false);

    const overview = await req('GET', '/api/memory/overview?sessionId=qa-session');
    assert.ok(overview.data.sessionArtifacts.some((a) => a.kind === 'quantum' && a.id === legacy.data.assessmentId));

    const levels = await req('GET', '/api/autonomy/levels');
    assert.equal(levels.status, 200);
    assert.equal(levels.data.levels.length, 5);
    assert.equal(levels.data.actions.length, 8);

    const evalAuto = await req('POST', '/api/autonomy/evaluate', { body: { actionId: 'isolate_test_endpoint', evidenceConfidence: 0.86, evidenceVerified: true, permissionGranted: true, essentialService: false, assetCriticality: 'low', incidentSeverity: 'high', policyMaxLevel: 4 } });
    assert.equal(evalAuto.status, 200);
    assert.equal(evalAuto.data.outcome, 'auto-allowed');
    assert.equal(evalAuto.data.executed, false);
    const evalDenied = await req('POST', '/api/autonomy/evaluate', { body: { actionId: 'disable_production_account', evidenceVerified: true, evidenceConfidence: 1, permissionGranted: true } });
    assert.equal(evalDenied.status, 200);
    assert.equal(evalDenied.data.outcome, 'approval-required');
    const evalBad = await req('POST', '/api/autonomy/evaluate', { body: { actionId: 'not-real' } });
    assert.equal(evalBad.status, 400);

    // Unified brain: quantum assessment runs the local engine and saves an artifact.
    const brainQ = await req('POST', '/api/brain/chat', { body: { message: 'Assess quantum readiness for the legacy finance inventory' } });
    assert.equal(brainQ.status, 200);
    assert.equal(brainQ.data.intent, 'quantum_assess');
    assert.equal(brainQ.data.capability.id, 'quantum_security');
    assert.deepEqual(brainQ.data.toolsUsed.map((t) => t.name), ['assessQuantumInventory']);
    assert.equal(brainQ.data.modelConnected, false);
    assert.match(brainQ.data.reply, /Quantum cryptographic readiness/);
    assert.match(brainQ.data.reply, /no live discovery/i);
    assert.ok(brainQ.data.generatedArtifactId);

    // Follow-up explanation uses the stored quantum artifact.
    const followUp = await req('POST', '/api/brain/chat', { body: { message: 'Explain the quantum findings' } });
    assert.equal(followUp.data.intent, 'artifact_explain');
    assert.equal(followUp.data.capability.id, 'quantum_security');
    assert.match(followUp.data.reply, /Quantum cryptographic assessment/);
    assert.equal(followUp.data.toolsUsed.length, 0);

    // Brain autonomy question explains the governed boundary and does not execute anything.
    const brainA = await req('POST', '/api/brain/chat', { body: { message: 'Evaluate adaptive autonomy for isolating a test endpoint' } });
    assert.equal(brainA.status, 200);
    assert.equal(brainA.data.intent, 'autonomy_policy');
    assert.equal(brainA.data.capability.id, 'adaptive_autonomy');
    assert.equal(brainA.data.toolsUsed.length, 0);
    assert.equal(brainA.data.modelConnected, false);
    assert.match(brainA.data.reply, /Level 0 — Observe/);
    assert.match(brainA.data.reply, /never executes anything/);

    // Conceptual phrasing is not misrouted into an assessment.
    const conceptual = await req('POST', '/api/brain/chat', { body: { message: 'What is quantum computing?' } });
    assert.notEqual(conceptual.data.intent, 'quantum_assess');
    assert.equal(conceptual.data.toolsUsed.length, 0);

    assert.equal(outbound, 0, 'no outbound provider call should be made for deterministic quantum/autonomy paths');
  }, { env: { NEXA_GROQ_ENABLED: 'true' }, fetchImpl: spyFetch });
});
