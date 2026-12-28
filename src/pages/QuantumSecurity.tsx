import React, { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, Atom, CheckCircle2, KeyRound, Play, RefreshCw, ShieldCheck } from 'lucide-react';
import { api } from '../lib/api';
import { Callout, EmptyState, Panel, SectionTitle, Spinner, cls } from '../components/ui';

interface QuantumSample {
  id: string;
  title: string;
  subtitle: string;
  description: string;
  expected: string;
  group: string;
  inventory: { organization?: string; inventoryVersion?: string; assets: unknown[] };
}

interface QuantumFinding {
  id: string;
  ruleId: string;
  title: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  confidence: number;
  verification: string;
  assetId: string;
  asset: string;
  algorithm: string;
  evidenceSummary: string;
  explanation: string;
  impact: string;
  remediation: string;
  references: string[];
}

interface QuantumAsset {
  id: string;
  asset: string;
  category: string;
  algorithm: string;
  algorithmLabel: string;
  usage: string;
  protocol?: string | null;
  library?: string | null;
  environment: string;
  owner: string;
  exposure: string;
  dataSensitivity: string;
  retentionYears: number;
  agility: string;
  quantumStatus: string;
  pqcStandard?: string | null;
  readiness: string;
  hndlRisk: boolean;
  recommendation: string;
}

interface MigrationPhase {
  phase: number;
  title: string;
  priority: string;
  rationale: string;
  assetIds: string[];
  actions: string[];
  validation: string[];
  references: string[];
  ownerApprovalRequired: boolean;
}

interface QuantumAssessment {
  assessmentId: string;
  generatedAt: string;
  organisation: string;
  inventoryVersion: string;
  summary: {
    totalAssets: number;
    pqcReadyAssets: number;
    hybridReadyAssets: number;
    quantumVulnerableAssets: number;
    hndlAssets: number;
    deprecatedAssets: number;
    unknownAssets: number;
    hardcodedAssets: number;
    findingsCount: number;
    severityCounts: Record<string, number>;
    score: number;
    rating: string;
  };
  standards: { id: string; algorithm: string; name: string; function: string; url: string }[];
  scope: { source: string; liveDiscovery: boolean; assetsAssessed: number; privateKeysCollected: boolean; cryptographyChanged: boolean };
  findings: QuantumFinding[];
  assets: QuantumAsset[];
  migrationPlan: MigrationPhase[];
  unknowns: { assetId: string; asset: string; issue: string }[];
  limitations: string[];
  artifactId?: string;
  engine?: { name: string; kind: string; description: string };
}

const SEVERITY_TONE: Record<string, string> = {
  critical: 'border-danger/35 bg-danger/10 text-danger',
  high: 'border-danger/30 bg-danger/10 text-[#ffb4ba]',
  medium: 'border-gold-500/30 bg-gold-500/10 text-gold-200',
  low: 'border-electric-400/30 bg-electric-500/10 text-electric-200',
  info: 'border-white/10 bg-white/[0.03] text-ink-300',
};

const READINESS_TONE: Record<string, string> = {
  'pqc-ready': 'border-safe/30 bg-safe/10 text-safe',
  'hybrid-transition': 'border-electric-400/30 bg-electric-500/10 text-electric-200',
  'hndl-exposed': 'border-danger/35 bg-danger/10 text-[#ffb4ba]',
  'quantum-vulnerable': 'border-gold-500/30 bg-gold-500/10 text-gold-200',
  'quantum-resistant': 'border-safe/30 bg-safe/10 text-safe',
  'review-margin': 'border-gold-500/25 bg-gold-500/[0.07] text-gold-200',
  'retire-legacy': 'border-gold-500/30 bg-gold-500/10 text-gold-200',
  'align-standard': 'border-gold-500/30 bg-gold-500/10 text-gold-200',
  'needs-confirmation': 'border-white/15 bg-white/[0.03] text-ink-300',
};

function Stat({ label, value, hint, tone = 'gold' }: { label: string; value: React.ReactNode; hint?: string; tone?: 'gold' | 'blue' | 'safe' | 'danger' }) {
  const accent = tone === 'blue' ? 'text-electric-200' : tone === 'safe' ? 'text-safe' : tone === 'danger' ? 'text-[#ff9aa3]' : 'text-gold-200';
  return (
    <Panel className="p-4">
      <div className="label">{label}</div>
      <div className={cls('mt-1.5 text-[22px] font-semibold leading-none tracking-tight', accent)}>{value}</div>
      {hint && <div className="mt-1.5 text-[11px] leading-snug text-ink-400">{hint}</div>}
    </Panel>
  );
}

export default function QuantumSecurity() {
  const [samples, setSamples] = useState<QuantumSample[]>([]);
  const [standards, setStandards] = useState<QuantumAssessment['standards']>([]);
  const [selectedId, setSelectedId] = useState('');
  const [inventoryText, setInventoryText] = useState('');
  const [result, setResult] = useState<QuantumAssessment | null>(null);
  const [tab, setTab] = useState<'findings' | 'inventory' | 'plan'>('findings');
  const [showJson, setShowJson] = useState(false);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api
      .get<{ samples: QuantumSample[]; standards: QuantumAssessment['standards'] }>('/api/samples/quantum')
      .then((data) => {
        if (!active) return;
        setSamples(data.samples || []);
        setStandards(data.standards || []);
        if (data.samples?.length) {
          setSelectedId(data.samples[0].id);
          setInventoryText(JSON.stringify(data.samples[0].inventory, null, 2));
        }
      })
      .catch((e) => active && setError(e instanceof Error ? e.message : 'Could not load quantum inventory samples.'))
      .finally(() => active && setLoading(false));
    return () => {
      active = false;
    };
  }, []);

  const selected = useMemo(() => samples.find((s) => s.id === selectedId) || null, [samples, selectedId]);

  function chooseSample(id: string) {
    const s = samples.find((x) => x.id === id);
    if (!s) return;
    setSelectedId(id);
    setInventoryText(JSON.stringify(s.inventory, null, 2));
    setError(null);
    setNotice(null);
  }

  function resetSample() {
    if (!selected) return;
    setInventoryText(JSON.stringify(selected.inventory, null, 2));
    setError(null);
    setNotice(null);
  }

  async function runAssessment() {
    setError(null);
    setNotice(null);
    let inventory: unknown;
    try {
      inventory = JSON.parse(inventoryText);
    } catch {
      setError('The inventory is not valid JSON. Fix the syntax or reload a sample.');
      return;
    }
    setBusy(true);
    try {
      const data = await api.post<QuantumAssessment>('/api/quantum/assess', { inventory });
      setResult(data);
      setTab('findings');
      setNotice(`Assessment ${data.assessmentId} completed from the declared inventory and saved to this session's artifacts.`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Assessment failed.');
    } finally {
      setBusy(false);
    }
  }

  const summary = result?.summary;

  return (
    <div className="space-y-8">
      <SectionTitle
        eyebrow="PQC-IE · local cryptographic intelligence slice"
        title="Quantum Security"
        subtitle="Assess a declared cryptographic inventory for post-quantum readiness: quantum-vulnerable algorithms, harvest-now-decrypt-later exposure, crypto-agility, and a phased migration plan aligned to FIPS 203, 204 and 205."
        right={
          <>
            <Link to="/autonomy" className="btn-ghost btn-sm"><ShieldCheck size={13} /> Adaptive Autonomy</Link>
            <Link to="/website-security" className="btn-ghost btn-sm"><KeyRound size={13} /> Website Security Lab</Link>
          </>
        }
      />

      <Callout tone="honesty" icon={<Atom size={15} />} title="Local PQC-IE slice">
        Deterministic assessment of supplied inventory JSON or synthetic samples. No live discovery, no private keys, and <strong className="text-ink-100">no automatic cryptographic changes</strong>.
      </Callout>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,0.86fr)_minmax(0,1.14fr)]">
        <Panel className="p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="label text-gold-400/80">Inventory</div>
              <h3 className="mt-1 text-[15px] font-semibold tracking-tight text-white">Choose a sample</h3>
            </div>
            <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-400">metadata only</span>
          </div>

          {loading ? (
            <div className="flex items-center gap-2 py-8 text-[12px] text-ink-400"><Spinner size={14} /> Loading samples…</div>
          ) : (
            <>
              <div className="grid gap-2 sm:grid-cols-3">
                {samples.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => chooseSample(s.id)}
                    className={cls(
                      'rounded-xl border px-3 py-2.5 text-left transition',
                      selectedId === s.id ? 'border-gold-500/50 bg-gold-500/[0.09] shadow-[inset_0_0_0_1px_rgba(242,220,155,0.12)]' : 'border-white/[0.07] bg-white/[0.02] hover:border-white/15 hover:bg-white/[0.035]',
                    )}
                  >
                    <div className="text-[12px] font-semibold text-ink-100">{s.title}</div>
                    <div className="mt-1 text-[10.5px] leading-snug text-ink-400">{s.subtitle}</div>
                  </button>
                ))}
              </div>
              {selected && (
                <div className="mt-3 rounded-lg border border-white/[0.04] bg-white/[0.015] px-3 py-2 text-[10.5px] leading-snug text-gold-300/80">
                  {selected.expected}.
                </div>
              )}

              <div className="mt-4 flex flex-wrap items-center gap-2">
                <button type="button" onClick={() => void runAssessment()} disabled={busy || loading} className="btn-gold">
                  {busy ? <Spinner size={14} /> : <Play size={14} />} {busy ? 'Assessing…' : 'Assess readiness'}
                </button>
                <button type="button" onClick={() => setShowJson((v) => !v)} className="btn-ghost btn-sm">
                  {showJson ? 'Hide JSON' : 'Edit JSON'}
                </button>
              </div>

              {showJson && (
                <div className="mt-4">
                  <div className="mb-1.5 flex items-center justify-between">
                    <label htmlFor="quantum-inventory" className="label">Inventory JSON</label>
                    <button type="button" onClick={resetSample} className="text-[10.5px] text-electric-300 hover:text-electric-200"><RefreshCw size={10} className="mr-1 inline" /> Reset</button>
                  </div>
                  <textarea
                    id="quantum-inventory"
                    value={inventoryText}
                    onChange={(e) => setInventoryText(e.target.value)}
                    spellCheck={false}
                    className="input min-h-[240px] w-full resize-y font-mono text-[11px] leading-relaxed"
                    aria-label="Quantum cryptographic inventory JSON"
                  />
                  <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[10px] text-ink-500">
                    <span>Metadata only — no private keys or secrets.</span>
                    <span>{inventoryText.length.toLocaleString()} chars</span>
                  </div>
                </div>
              )}

              {error && (
                <div className="mt-3 flex items-start gap-2 rounded-lg border border-danger/30 bg-danger/[0.08] px-3 py-2 text-[11.5px] leading-snug text-[#ffb4ba]">
                  <AlertTriangle size={14} className="mt-0.5 shrink-0" /> <span>{error}</span>
                </div>
              )}
              {notice && !error && (
                <div className="mt-3 flex items-start gap-2 rounded-lg border border-safe/25 bg-safe/[0.06] px-3 py-2 text-[11.5px] leading-snug text-ink-200">
                  <CheckCircle2 size={14} className="mt-0.5 shrink-0 text-safe" /> <span>{notice}</span>
                </div>
              )}

              <div className="mt-5 border-t border-white/[0.05] pt-3">
                <div className="label mb-1.5">Standards baseline</div>
                <div className="flex flex-wrap gap-1.5">
                  {(standards.length ? standards : [
                    { id: 'FIPS 203', algorithm: 'ML-KEM', function: 'Post-quantum key establishment' },
                    { id: 'FIPS 204', algorithm: 'ML-DSA', function: 'Post-quantum digital signatures' },
                    { id: 'FIPS 205', algorithm: 'SLH-DSA', function: 'Hash-based digital signatures' },
                  ]).map((s) => (
                    <span key={s.id} className="chip border-white/[0.06] bg-white/[0.02] text-[10px] text-ink-400" title={s.function}>
                      <span className="font-mono text-gold-300">{s.id}</span> {s.algorithm}
                    </span>
                  ))}
                </div>
              </div>
            </>
          )}
        </Panel>

        <div className="min-w-0 space-y-4">
          {!result ? (
            <Panel className="flex min-h-[420px] items-center justify-center p-6">
              <EmptyState
                icon={<Atom size={22} />}
                title="No quantum inventory assessed yet"
                text="Run a sample — or edit the JSON — to see findings and a FIPS 203/204/205 migration plan."
              />
            </Panel>
          ) : (
            <>
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                <Stat label="Readiness" value={`${summary!.score}/100`} hint={summary!.rating} tone={summary!.score >= 90 ? 'safe' : summary!.score >= 70 ? 'blue' : summary!.score >= 45 ? 'gold' : 'danger'} />
                <Stat label="Inventory" value={summary!.totalAssets} hint={`${summary!.pqcReadyAssets} PQC-ready · ${summary!.hybridReadyAssets} hybrid`} tone="blue" />
                <Stat label="Quantum exposure" value={summary!.quantumVulnerableAssets} hint={`${summary!.hndlAssets} harvest-now-decrypt-later · ${summary!.unknownAssets} unknown`} tone="danger" />
                <Stat label="Findings" value={summary!.findingsCount} hint={`${summary!.severityCounts.critical || 0} critical · ${summary!.severityCounts.high || 0} high · ${summary!.severityCounts.medium || 0} medium · ${summary!.severityCounts.low || 0} low`} tone="gold" />
              </div>

              <Panel className="overflow-hidden">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.06] px-4 py-3">
                  <div className="min-w-0">
                    <div className="text-[13px] font-semibold text-white">{result.organisation}</div>
                    <div className="mt-0.5 text-[10.5px] text-ink-500">Inventory {result.inventoryVersion} · {result.assets.length} asset(s) · assessment {result.assessmentId}</div>
                  </div>
                  <div className="flex gap-1.5">
                    {(
                      [
                        ['findings', `Findings (${result.findings.length})`],
                        ['inventory', `Inventory (${result.assets.length})`],
                        ['plan', `Migration plan (${result.migrationPlan.length})`],
                      ] as const
                    ).map(([key, label]) => (
                      <button
                        key={key}
                        type="button"
                        onClick={() => setTab(key)}
                        className={cls('rounded-lg px-2.5 py-1.5 text-[11px] font-medium transition', tab === key ? 'bg-gold-500/15 text-gold-200 shadow-[inset_0_0_0_1px_rgba(242,220,155,0.25)]' : 'text-ink-400 hover:bg-white/[0.04] hover:text-ink-100')}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                {tab === 'findings' && (
                  <div className="space-y-2.5 p-4">
                    {result.findings.length === 0 ? (
                      <div className="rounded-xl border border-safe/20 bg-safe/[0.05] px-4 py-4 text-[12px] leading-relaxed text-ink-200">
                        <CheckCircle2 size={15} className="mr-1.5 inline text-safe" /> No findings were raised for the declared inventory. This only reflects the declared metadata and does not prove the real estate is quantum-safe.
                      </div>
                    ) : (
                      result.findings.map((f) => (
                        <div key={f.id} className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className={cls('chip border text-[9.5px] font-semibold uppercase tracking-wider', SEVERITY_TONE[f.severity] || SEVERITY_TONE.info)}>{f.severity}</span>
                            <span className="font-mono text-[10px] text-ink-500">{f.ruleId}</span>
                            <span className="ml-auto text-[10px] text-ink-500">confidence {Math.round(f.confidence * 100)}%</span>
                          </div>
                          <div className="mt-2 text-[12.5px] font-semibold leading-snug text-ink-100">{f.title}</div>
                          <div className="mt-1 text-[11px] text-ink-400">Asset <span className="font-mono text-ink-300">{f.assetId}</span> · algorithm <span className="font-mono text-gold-300">{f.algorithm}</span></div>
                          <p className="mt-2 text-[11.5px] leading-relaxed text-ink-300">{f.evidenceSummary}</p>
                          <p className="mt-1.5 text-[11.5px] leading-relaxed text-ink-400"><span className="font-medium text-ink-200">Remediation:</span> {f.remediation}</p>
                          {f.references?.length > 0 && (
                            <div className="mt-2 flex flex-wrap gap-1.5">
                              {f.references.slice(0, 3).map((r) => (
                                <span key={r} className="chip border-white/[0.06] bg-white/[0.02] text-[9.5px] text-ink-500">{r}</span>
                              ))}
                            </div>
                          )}
                        </div>
                      ))
                    )}
                    {result.unknowns.length > 0 && (
                      <div className="mt-3 rounded-xl border border-gold-500/20 bg-gold-500/[0.04] p-3.5">
                        <div className="mb-2 flex items-center gap-2 text-[12px] font-semibold text-gold-200"><AlertTriangle size={13} /> Coverage gaps / owner follow-up</div>
                        <ul className="space-y-1 text-[11px] leading-snug text-ink-300">
                          {result.unknowns.slice(0, 8).map((u, i) => (
                            <li key={`${u.assetId}-${i}`}>• <span className="font-mono text-ink-200">{u.assetId}</span> — {u.issue}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}

                {tab === 'inventory' && (
                  <div className="overflow-x-auto">
                    <table className="w-full min-w-[860px] border-collapse text-left text-[11px]">
                      <thead>
                        <tr className="border-b border-white/[0.07] text-[9.5px] uppercase tracking-wider text-ink-500">
                          <th className="px-3 py-2 font-medium">Asset</th>
                          <th className="px-3 py-2 font-medium">Algorithm</th>
                          <th className="px-3 py-2 font-medium">Use / category</th>
                          <th className="px-3 py-2 font-medium">Exposure</th>
                          <th className="px-3 py-2 font-medium">Sensitivity / retention</th>
                          <th className="px-3 py-2 font-medium">Agility</th>
                          <th className="px-3 py-2 font-medium">Status</th>
                          <th className="px-3 py-2 font-medium">Owner</th>
                        </tr>
                      </thead>
                      <tbody>
                        {result.assets.map((a) => (
                          <tr key={a.id} className="border-b border-white/[0.04] align-top last:border-0">
                            <td className="px-3 py-2.5"><div className="font-medium text-ink-100">{a.asset}</div><div className="mt-0.5 font-mono text-[9.5px] text-ink-500">{a.id}</div></td>
                            <td className="px-3 py-2.5"><div className="font-mono text-gold-300">{a.algorithm}</div><div className="mt-0.5 text-[10px] text-ink-500">{a.algorithmLabel}</div></td>
                            <td className="px-3 py-2.5 text-ink-300">{a.category}<div className="text-[10px] text-ink-500">{a.usage}</div></td>
                            <td className="px-3 py-2.5 text-ink-300">{a.exposure}</td>
                            <td className="px-3 py-2.5 text-ink-300">{a.dataSensitivity}<div className="text-[10px] text-ink-500">{a.retentionYears > 0 ? `${a.retentionYears} yr` : 'retention n/a'}</div></td>
                            <td className="px-3 py-2.5 text-ink-300">{a.agility}</td>
                            <td className="px-3 py-2.5"><span className={cls('chip border text-[9.5px]', READINESS_TONE[a.readiness] || READINESS_TONE['needs-confirmation'])}>{a.readiness.replace(/-/g, ' ')}</span>{a.hndlRisk && <div className="mt-1 text-[9.5px] font-medium text-[#ff9aa3]">HNDL exposure</div>}</td>
                            <td className="px-3 py-2.5 text-ink-400">{a.owner}<div className="text-[10px] text-ink-500">{a.environment}</div></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {tab === 'plan' && (
                  <div className="space-y-2.5 p-4">
                    {result.migrationPlan.map((p) => (
                      <div key={p.phase} className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="flex h-6 w-6 items-center justify-center rounded-lg border border-gold-500/25 bg-gold-500/[0.08] font-mono text-[10px] text-gold-300">{p.phase}</span>
                          <div className="text-[12.5px] font-semibold text-ink-100">{p.title}</div>
                          <span className={cls('chip border text-[9.5px] uppercase tracking-wider', p.priority === 'now' ? 'border-danger/30 bg-danger/[0.08] text-[#ffb4ba]' : p.priority === 'next' ? 'border-gold-500/25 bg-gold-500/[0.07] text-gold-200' : 'border-white/10 bg-white/[0.03] text-ink-400')}>{p.priority}</span>
                        </div>
                        <p className="mt-1.5 text-[11.5px] leading-relaxed text-ink-300">{p.rationale}</p>
                        {p.assetIds.length > 0 && <div className="mt-1.5 text-[10.5px] text-ink-500">Assets: <span className="font-mono text-ink-300">{p.assetIds.slice(0, 8).join(', ')}{p.assetIds.length > 8 ? ` +${p.assetIds.length - 8}` : ''}</span></div>}
                        <ul className="mt-2 space-y-1 text-[11px] leading-relaxed text-ink-300">
                          {p.actions.map((a) => <li key={a}>• {a}</li>)}
                        </ul>
                        <div className="mt-2 text-[10.5px] leading-snug text-ink-500"><span className="font-medium text-ink-300">Validation:</span> {p.validation.join(' ')}</div>
                        <div className="mt-1.5 flex flex-wrap gap-1.5">
                          {p.references.map((r) => <span key={r} className="chip border-white/[0.06] bg-white/[0.02] text-[9.5px] text-ink-500">{r}</span>)}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </Panel>

              <Callout tone="honesty" icon={<ShieldCheck size={15} />} title="Scope and limitations">
                <span className="text-[11.5px]">Declared inventory only · live discovery: {String(result.scope.liveDiscovery)} · private keys collected: {String(result.scope.privateKeysCollected)} · cryptography changed: {String(result.scope.cryptographyChanged)}. Classification is heuristic from algorithm names; validate real configurations with authorised discovery. Quantum timelines are uncertain; ratings are directional.</span>
              </Callout>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
