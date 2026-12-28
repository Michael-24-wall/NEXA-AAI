import React, { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, Info, Lock, Play, ShieldCheck, XCircle } from 'lucide-react';
import { api } from '../lib/api';
import { Callout, EmptyState, Panel, SectionTitle, Spinner, cls } from '../components/ui';

interface AutonomyLevel {
  level: number;
  id: string;
  name: string;
  behaviour: string;
  example: string;
  canChangeSystems: boolean;
  approval: string;
}

interface AutonomyAction {
  id: string;
  title: string;
  description: string;
  level: number;
  impact: string;
  defaultAssetCriticality: string;
  reversible: boolean;
  example: string;
  recoveryPath: string;
}

interface PolicyReason {
  code: string;
  type: 'info' | 'confirm' | 'warning' | 'blocker';
  message: string;
}

interface AutonomyResult {
  evaluationId: string;
  generatedAt: string;
  outcome: 'allowed' | 'recommend' | 'auto-allowed' | 'approval-required' | 'denied';
  outcomeLabel: string;
  outcomeTone: string;
  assignedLevel: number;
  approvedForAutomation: boolean;
  requiresApproval: boolean;
  advisoryOnly: boolean;
  executed: boolean;
  action: AutonomyAction;
  factors: Record<string, unknown>;
  reasons: PolicyReason[];
  safeguards: string[];
  recoveryPath: string;
  auditRecord: Record<string, unknown>;
  limitations: string[];
}

const OUTCOME_CLASS: Record<string, string> = {
  safe: 'border-safe/35 bg-safe/10 text-safe',
  blue: 'border-electric-400/35 bg-electric-500/10 text-electric-200',
  gold: 'border-gold-500/35 bg-gold-500/10 text-gold-200',
  danger: 'border-danger/35 bg-danger/10 text-[#ffb4ba]',
};

const REASON_STYLE: Record<string, string> = {
  info: 'border-electric-400/20 bg-electric-500/[0.05] text-electric-100',
  confirm: 'border-safe/25 bg-safe/[0.06] text-ink-100',
  warning: 'border-gold-500/25 bg-gold-500/[0.06] text-gold-100',
  blocker: 'border-danger/30 bg-danger/[0.07] text-[#ffc2c7]',
};

export default function AdaptiveAutonomy() {
  const [levels, setLevels] = useState<AutonomyLevel[]>([]);
  const [actions, setActions] = useState<AutonomyAction[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [actionId, setActionId] = useState('isolate_test_endpoint');
  const [evidenceConfidence, setEvidenceConfidence] = useState(0.86);
  const [evidenceVerified, setEvidenceVerified] = useState(true);
  const [permissionGranted, setPermissionGranted] = useState(true);
  const [essentialService, setEssentialService] = useState(false);
  const [assetCriticality, setAssetCriticality] = useState('low');
  const [incidentSeverity, setIncidentSeverity] = useState('high');
  const [policyMaxLevel, setPolicyMaxLevel] = useState(4);
  const [actor, setActor] = useState('local-operator');

  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<AutonomyResult | null>(null);

  useEffect(() => {
    let active = true;
    api
      .get<{ levels: AutonomyLevel[]; actions: AutonomyAction[] }>('/api/autonomy/levels')
      .then((data) => {
        if (!active) return;
        setLevels(data.levels || []);
        setActions(data.actions || []);
        const preferred = (data.actions || []).find((a) => a.id === 'isolate_test_endpoint') || (data.actions || [])[0];
        if (preferred) {
          setActionId(preferred.id);
          setAssetCriticality(preferred.defaultAssetCriticality);
        }
      })
      .catch((e) => active && setError(e instanceof Error ? e.message : 'Could not load autonomy policy.'))
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
    };
  }, []);

  const selectedAction = useMemo(() => actions.find((a) => a.id === actionId) || null, [actions, actionId]);

  function changeAction(id: string) {
    setActionId(id);
    const a = actions.find((x) => x.id === id);
    if (a) setAssetCriticality(a.defaultAssetCriticality);
    setResult(null);
  }

  async function evaluate() {
    setError(null);
    setBusy(true);
    try {
      const data = await api.post<AutonomyResult>('/api/autonomy/evaluate', {
        actionId,
        evidenceConfidence,
        evidenceVerified,
        permissionGranted,
        essentialService,
        assetCriticality,
        incidentSeverity,
        policyMaxLevel,
        actor,
      });
      setResult(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Policy evaluation failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-8">
      <SectionTitle
        eyebrow="Adaptive autonomy · governed security fabric"
        title="Adaptive Autonomy"
        subtitle="Evaluate whether a proposed defensive action may be observed, analysed, recommended or pre-approved automatically — and when a named human must decide. Every evaluation is explainable, audit-ready and never executed here."
        right={
          <>
            <Link to="/quantum-security" className="btn-ghost btn-sm"><ShieldCheck size={13} /> Quantum Security</Link>
            <Link to="/incident-response" className="btn-ghost btn-sm"><Lock size={13} /> Incident Response</Link>
          </>
        }
      />

      <Callout tone="honesty" icon={<Lock size={15} />} title="Policy evaluation only — not action execution">
        Evaluates declared evidence, permission and risk factors. <strong className="text-ink-100">No connectors; nothing is executed, queued or isolated.</strong> Level 4 always requires human approval.
      </Callout>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,0.86fr)_minmax(0,1.14fr)]">
        <Panel className="p-5 sm:p-6">
          <div className="label text-gold-400/90">Operating levels</div>
          <h3 className="mt-1 text-[16px] font-semibold tracking-tight text-white">How much may NEXA do?</h3>
          <p className="mt-1.5 text-[12px] leading-relaxed text-ink-400">Adaptive means risk-aware and permission-aware, not unlimited self-direction.</p>

          {loading ? (
            <div className="flex items-center gap-2 py-8 text-[12px] text-ink-400"><Spinner size={14} /> Loading levels…</div>
          ) : (
            <div className="mt-4 space-y-2">
              {levels.map((l) => (
                <div key={l.level} className={cls('rounded-xl border p-3', l.level <= 1 ? 'border-safe/15 bg-safe/[0.03]' : l.level === 2 ? 'border-electric-400/15 bg-electric-500/[0.03]' : l.level === 3 ? 'border-gold-500/20 bg-gold-500/[0.04]' : 'border-danger/20 bg-danger/[0.04]')}>
                  <div className="flex items-center gap-2">
                    <span className={cls('flex h-6 w-6 shrink-0 items-center justify-center rounded-lg border font-mono text-[10px]', l.level <= 1 ? 'border-safe/25 text-safe' : l.level === 2 ? 'border-electric-400/25 text-electric-200' : l.level === 3 ? 'border-gold-500/25 text-gold-300' : 'border-danger/25 text-[#ffb4ba]')}>{l.level}</span>
                    <span className="text-[12.5px] font-semibold text-ink-100">{l.name}</span>
                    <span className="ml-auto text-[9.5px] uppercase tracking-wider text-ink-500">{l.canChangeSystems ? 'can change systems' : 'read-only / advisory'}</span>
                  </div>
                  <div className="mt-1.5 text-[11.5px] leading-snug text-ink-300">{l.behaviour} <span className="text-ink-500">· e.g. {l.example}</span></div>
                  <div className="mt-1 text-[10.5px] leading-snug text-ink-500">{l.approval}</div>
                </div>
              ))}
            </div>
          )}
        </Panel>

        <Panel className="p-5 sm:p-6">
          <div className="label text-gold-400/90">Policy evaluator</div>
          <h3 className="mt-1 text-[16px] font-semibold tracking-tight text-white">Evaluate a proposed action</h3>
          <p className="mt-1.5 text-[12px] leading-relaxed text-ink-400">All inputs are declared scenario factors. Change them to see how the decision changes.</p>

          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <label htmlFor="autonomy-action" className="label">Proposed action</label>
              <select id="autonomy-action" className="input mt-1.5" value={actionId} onChange={(e) => changeAction(e.target.value)}>
                {actions.map((a) => (
                  <option key={a.id} value={a.id}>Level {a.level} — {a.title}</option>
                ))}
              </select>
              {selectedAction && (
                <div className="mt-1.5 rounded-lg border border-white/[0.05] bg-white/[0.02] px-3 py-2 text-[11px] leading-snug text-ink-400">
                  {selectedAction.description} <span className="text-ink-500">Example: {selectedAction.example}.</span>
                </div>
              )}
            </div>

            <div>
              <label htmlFor="evidence-confidence" className="label">Evidence confidence: <span className="font-mono text-gold-300">{evidenceConfidence.toFixed(2)}</span></label>
              <input
                id="evidence-confidence"
                type="range"
                min={0}
                max={1}
                step={0.01}
                value={evidenceConfidence}
                onChange={(e) => setEvidenceConfidence(Number(e.target.value))}
                className="mt-2 w-full accent-[#f2dc9b]"
              />
              <div className="mt-1 flex justify-between text-[9.5px] text-ink-500"><span>0.00 · low</span><span>0.80 auto threshold</span><span>1.00</span></div>
            </div>
            <div>
              <label htmlFor="incident-severity" className="label">Incident severity</label>
              <select id="incident-severity" className="input mt-1.5" value={incidentSeverity} onChange={(e) => setIncidentSeverity(e.target.value)}>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>

            <div>
              <label htmlFor="asset-criticality" className="label">Asset criticality</label>
              <select id="asset-criticality" className="input mt-1.5" value={assetCriticality} onChange={(e) => setAssetCriticality(e.target.value)}>
                <option value="low">Low (e.g. test endpoint)</option>
                <option value="moderate">Moderate</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
            <div>
              <label htmlFor="policy-ceiling" className="label">Organisation policy ceiling</label>
              <select id="policy-ceiling" className="input mt-1.5" value={policyMaxLevel} onChange={(e) => setPolicyMaxLevel(Number(e.target.value))}>
                {[0, 1, 2, 3, 4].map((n) => <option key={n} value={n}>Level {n}{n === 0 ? ' — observe only' : n === 1 ? ' — analyse max' : n === 2 ? ' — recommend max' : n === 3 ? ' — controlled action max' : ' — includes restricted critical'}</option>)}
              </select>
            </div>

            <div className="sm:col-span-2">
              <label htmlFor="policy-actor" className="label">Accountable identity (for the decision record)</label>
              <input id="policy-actor" className="input mt-1.5" value={actor} onChange={(e) => setActor(e.target.value)} maxLength={80} placeholder="e.g. soc-lead@example.test" />
            </div>

            <div className="sm:col-span-2 grid gap-2 sm:grid-cols-3">
              {[
                { checked: evidenceVerified, set: setEvidenceVerified, label: 'Evidence verified', hint: 'Verified from authoritative evidence' },
                { checked: permissionGranted, set: setPermissionGranted, label: 'Response permission granted', hint: 'Explicit, scoped write/response permission' },
                { checked: essentialService, set: setEssentialService, label: 'Essential service', hint: 'Action could interrupt essential services' },
              ].map((c) => (
                <label key={c.label} className={cls('flex cursor-pointer items-start gap-2 rounded-lg border px-3 py-2.5 transition', c.checked ? 'border-gold-500/25 bg-gold-500/[0.05]' : 'border-white/[0.06] bg-white/[0.02] hover:border-white/12')}>
                  <input type="checkbox" checked={c.checked} onChange={(e) => c.set(e.target.checked)} className="mt-0.5 h-3.5 w-3.5 accent-[#f2dc9b]" />
                  <span>
                    <span className="block text-[11.5px] font-medium text-ink-100">{c.label}</span>
                    <span className="mt-0.5 block text-[10px] leading-snug text-ink-500">{c.hint}</span>
                  </span>
                </label>
              ))}
            </div>
          </div>

          {error && (
            <div className="mt-3 flex items-start gap-2 rounded-lg border border-danger/30 bg-danger/[0.08] px-3 py-2 text-[11.5px] leading-snug text-[#ffb4ba]">
              <AlertTriangle size={14} className="mt-0.5 shrink-0" /> <span>{error}</span>
            </div>
          )}

          <div className="mt-4 flex flex-wrap items-center gap-2">
            <button type="button" onClick={() => void evaluate()} disabled={busy || loading || !selectedAction} className="btn-gold">
              {busy ? <Spinner size={14} /> : <Play size={14} />} {busy ? 'Evaluating policy…' : 'Evaluate policy'}
            </button>
            <span className="text-[10.5px] text-ink-500">Deterministic decision · no action executed · no Groq</span>
          </div>
        </Panel>
      </div>

      {!result ? (
        <Panel className="p-6">
          <EmptyState
            icon={<ShieldCheck size={22} />}
            title="No policy evaluation yet"
            text="Choose a proposed action above to see whether it is allowed, advisory, approval-gated or denied."
          />
        </Panel>
      ) : (
        <div className="grid gap-5 lg:grid-cols-[minmax(0,1.1fr)_minmax(0,0.9fr)]">
          <Panel className="p-5 sm:p-6">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="label text-gold-400/90">Decision</div>
                <h3 className="mt-1 text-[17px] font-semibold tracking-tight text-white">{result.action.title}</h3>
                <div className="mt-1 text-[11px] text-ink-500">Level {result.assignedLevel} · {result.action.reversible ? 'reversible' : 'irreversible'} · impact {result.action.impact}</div>
              </div>
              <span className={cls('chip border px-3 py-1.5 text-[11px] font-semibold', OUTCOME_CLASS[result.outcomeTone] || OUTCOME_CLASS.gold)}>{result.outcomeLabel}</span>
            </div>

            <div className="mt-4 grid gap-2 sm:grid-cols-3">
              <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2">
                <div className="text-[9.5px] uppercase tracking-wider text-ink-500">Approved for automation</div>
                <div className={cls('mt-1 text-[12px] font-semibold', result.approvedForAutomation ? 'text-safe' : 'text-ink-300')}>{result.approvedForAutomation ? 'Yes — policy only' : 'No'}</div>
              </div>
              <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2">
                <div className="text-[9.5px] uppercase tracking-wider text-ink-500">Human approval</div>
                <div className={cls('mt-1 text-[12px] font-semibold', result.requiresApproval ? 'text-gold-200' : 'text-ink-300')}>{result.requiresApproval ? 'Required' : 'Not required'}</div>
              </div>
              <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2">
                <div className="text-[9.5px] uppercase tracking-wider text-ink-500">Action executed</div>
                <div className="mt-1 text-[12px] font-semibold text-ink-300">No — evaluation only</div>
              </div>
            </div>

            <div className="mt-4">
              <div className="label mb-2">Reasons</div>
              <div className="space-y-1.5">
                {result.reasons.map((r, i) => (
                  <div key={`${r.code}-${i}`} className={cls('flex items-start gap-2 rounded-lg border px-3 py-2 text-[11.5px] leading-snug', REASON_STYLE[r.type] || REASON_STYLE.info)}>
                    {r.type === 'confirm' ? <CheckCircle2 size={13} className="mt-0.5 shrink-0" /> : r.type === 'blocker' ? <XCircle size={13} className="mt-0.5 shrink-0" /> : r.type === 'warning' ? <AlertTriangle size={13} className="mt-0.5 shrink-0" /> : <Info size={13} className="mt-0.5 shrink-0" />}
                    <span><span className="font-mono text-[9.5px] uppercase tracking-wider opacity-70">{r.code}</span><br />{r.message}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="mt-4 rounded-xl border border-white/[0.06] bg-white/[0.02] p-3">
              <div className="label mb-1.5">Safeguards and recovery path</div>
              <ul className="space-y-1 text-[11.5px] leading-relaxed text-ink-300">
                {result.safeguards.map((s) => <li key={s}>• {s}</li>)}
              </ul>
            </div>
          </Panel>

          <div className="space-y-4">
            <Panel className="p-5">
              <div className="label mb-2">Audit-ready decision record</div>
              <dl className="space-y-1.5 text-[11.5px]">
                {[
                  ['Decision ID', result.evaluationId],
                  ['Actor', result.auditRecord.actor as string],
                  ['Action', `${result.action.id} (Level ${result.assignedLevel})`],
                  ['Outcome', result.outcome],
                  ['Executed', 'false'],
                  ['Policy version', result.auditRecord.policyVersion as string],
                  ['Evidence confidence', `${((result.factors.evidence as { confidence?: number })?.confidence ?? 0).toFixed(2)} · verified ${String((result.factors.evidence as { verified?: boolean })?.verified)}`],
                ].map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-3 border-b border-white/[0.04] pb-1.5 last:border-0">
                    <dt className="text-ink-500">{k}</dt>
                    <dd className="text-right font-mono text-[10.5px] text-ink-200">{v}</dd>
                  </div>
                ))}
              </dl>
              <p className="mt-3 text-[10.5px] leading-snug text-ink-500">Returned for traceability; this local evaluator does not persist a tamper-evident audit log or execute actions.</p>
            </Panel>

            <Callout tone="honesty" icon={<Info size={14} />} title="Baseline policy limitations">
              <span className="text-[11px] leading-relaxed">{result.limitations.slice(0, 3).join(' ')}</span>
            </Callout>
          </div>
        </div>
      )}
    </div>
  );
}
