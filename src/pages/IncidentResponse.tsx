import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronRight,
  ClipboardList,
  Clock3,
  Download,
  FileText,
  Flame,
  Info,
  ListChecks,
  MessageSquareText,
  Plus,
  RefreshCw,
  Scale,
  ShieldAlert,
  Siren,
  Sparkles,
  Trash2,
  UserCheck,
} from 'lucide-react';
import { api, downloadFile } from '../lib/api';
import { useApp } from '../lib/AppContext';
import type { IncidentReport, MemoryOverview, SessionArtifact } from '../lib/types';
import { Callout, EmptyState, Panel, SectionTitle, SeverityBadge, Spinner, StatusPill, TabBar, cls } from '../components/ui';

const SEV_OPTIONS = [
  { id: 'auto', label: 'Auto (highest finding)' },
  { id: 'high', label: 'High' },
  { id: 'medium', label: 'Medium' },
  { id: 'low', label: 'Low' },
  { id: 'critical', label: 'Critical' },
];

const KIND_ICON: Record<string, React.ReactNode> = {
  code: <FileText size={13} />,
  lab: <ShieldAlert size={13} />,
  network: <ListChecks size={13} />,
  forensics: <Clock3 size={13} />,
  threat: <AlertTriangle size={13} />,
  research: <FileText size={13} />,
  incident: <Siren size={13} />,
};

export default function IncidentResponse() {
  const { askNexa, bumpData, toast } = useApp();
  const [memory, setMemory] = useState<MemoryOverview | null>(null);
  const [title, setTitle] = useState('');
  const [severity, setSeverity] = useState('auto');
  const [assets, setAssets] = useState('');
  const [notes, setNotes] = useState('');
  const [analyst, setAnalyst] = useState('');
  const [selectedIds, setSelectedIds] = useState<string[] | null>(null);
  const [manualFindings, setManualFindings] = useState<{ title: string; severity: string; detail: string }[]>([]);
  const [mfTitle, setMfTitle] = useState('');
  const [mfSeverity, setMfSeverity] = useState('high');
  const [mfDetail, setMfDetail] = useState('');
  const [result, setResult] = useState<IncidentReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState('overview');

  useEffect(() => {
    api
      .get<MemoryOverview>('/api/memory/overview')
      .then((m) => {
        setMemory(m);
        setSelectedIds((prev) => {
          if (prev !== null) return prev;
          return m.sessionArtifacts.filter((a) => ['code', 'lab', 'network', 'forensics'].includes(a.kind)).map((a) => a.id);
        });
      })
      .catch(() => setMemory(null));
  }, [bumpData]);

  const artifacts: SessionArtifact[] = memory?.sessionArtifacts || [];
  const selected = selectedIds || [];
  const toggleArtifact = (id: string) => setSelectedIds((prev) => {
    const cur = prev || [];
    return cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id];
  });

  const addManual = () => {
    if (!mfTitle.trim()) return;
    setManualFindings((prev) => [...prev, { title: mfTitle.trim(), severity: mfSeverity, detail: mfDetail.trim() }]);
    setMfTitle('');
    setMfDetail('');
  };

  const loadExample = () => {
    setTitle('Suspected credential compromise on edge gateway');
    setAssets('edge-gw (SSH gateway), deploy service account, svc_backup account');
    setSeverity('high');
    setAnalyst(analyst || 'Incident commander (draft)');
    setNotes('2026-01-14T02:11:03Z Multiple failed SSH logins from 203.0.113.45 against admin, oracle, ubuntu and deploy.\n2026-01-14T02:12:04Z Successful public-key login for deploy from the same address.\n2026-01-14T02:12:30Z Privileged curl download of payload from cdn-update-sync.example.\n2026-01-14T02:12:58Z New account svc_backup created with UID 0.\n2026-01-14T02:13:12Z Suspicious cron entry added for root.');
    if (manualFindings.length === 0) {
      setManualFindings([
        { title: 'Repeated failed SSH logins followed by successful authentication', severity: 'high', detail: 'Six failed password attempts from 203.0.113.45 were followed by a successful publickey login for deploy from the same address. Correlated from synthetic auth.log evidence.' },
        { title: 'Unauthorised privileged account creation', severity: 'high', detail: 'useradd created svc_backup with UID 0 two minutes after the successful login, followed by a suspicious cron entry and a password change.' },
      ]);
    }
    toast('Example incident loaded. Review the fields and select the evidence to include.', 'info');
  };

  const generate = async () => {
    if (!title.trim()) {
      toast('Give the incident a title so the report is identifiable.', 'error');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const payload = {
        title: title.trim(),
        notes: notes.trim(),
        assets: assets.trim(),
        analyst: analyst.trim() || undefined,
        severity: severity === 'auto' ? undefined : severity,
        artifactIds: selected,
        manualFindings: manualFindings.filter((m) => m.title),
      };
      const res = await api.post<IncidentReport>('/api/incident/generate', payload);
      setResult(res);
      window.setTimeout(() => document.getElementById('incident-result')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 160);
      setTab('overview');
      bumpData();
      toast(`Incident report ${res.incidentId} generated (${res.severity}, pending human approval).`, 'success');
    } catch (e: any) {
      setError(e?.message || 'Could not generate the incident report.');
      toast(e?.message || 'Could not generate the incident report.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const approvalCount = result ? result.humanApproval.checklist.length : 0;
  const savedReportId = result?.savedReportId;

  return (
    <div className="space-y-6">
      <SectionTitle
        eyebrow="Cyber Intelligence Centre · F"
        title="Incident Response"
        subtitle="Organise analysed evidence into a structured incident report: overview, severity rationale, evidence references, potential impact, timeline, containment and recovery recommendations, discussion prompts and a human approval gate."
        right={
          <button type="button" className="btn-ghost btn-sm" onClick={loadExample}><Sparkles size={13} /> Load example incident</button>
        }
      />

      <Callout tone="warning" icon={<UserCheck size={15} />} title="Human approval is a design boundary, not a footnote">
        NEXA does not isolate hosts, revoke credentials, block addresses, notify anyone or change any system. It organises the evidence you provide and maps it to a defensive playbook. Every recommended action is marked <strong className="text-ink-100">“requires human approval”</strong> and the report is a draft until a named person signs off.
      </Callout>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,0.82fr)_minmax(0,1.18fr)]">
        {/* Intake form */}
        <Panel className="p-4 sm:p-5">
          <div className="mb-4 flex items-center gap-2">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-gold-500/30 bg-gold-500/[0.07] text-gold-300"><ClipboardList size={17} /></div>
            <div>
              <div className="text-[14px] font-semibold text-white">Incident intake</div>
              <div className="text-[11px] text-ink-400">Only what you supply is used — nothing is assumed.</div>
            </div>
          </div>

          <label className="mb-3 block">
            <span className="label mb-1 block">Incident title *</span>
            <input className="input" value={title} onChange={(e) => setTitle(e.target.value)} maxLength={160} placeholder="e.g. Suspected credential compromise on edge gateway" />
          </label>

          <div className="mb-3 grid gap-3 sm:grid-cols-2">
            <label className="block">
              <span className="label mb-1 block">Severity</span>
              <select className="input" value={severity} onChange={(e) => setSeverity(e.target.value)}>
                {SEV_OPTIONS.map((o) => <option key={o.id} value={o.id}>{o.label}</option>)}
              </select>
            </label>
            <label className="block">
              <span className="label mb-1 block">Analyst / preparer</span>
              <input className="input" value={analyst} onChange={(e) => setAnalyst(e.target.value)} maxLength={80} placeholder="Name or role (for the draft)" />
            </label>
          </div>

          <label className="mb-3 block">
            <span className="label mb-1 block">Affected assets / scope</span>
            <input className="input" value={assets} onChange={(e) => setAssets(e.target.value)} maxLength={300} placeholder="Hosts, accounts, services, data classification…" />
          </label>

          <label className="mb-3 block">
            <span className="label mb-1 block">Observations &amp; notes</span>
            <textarea className="input min-h-[110px] resize-y leading-relaxed" value={notes} onChange={(e) => setNotes(e.target.value)} maxLength={4000} placeholder="What was observed? Prefix lines with an ISO timestamp (2026-01-14T02:12:04Z …) to place them on the timeline." />
            <span className="mt-1 block text-[10.5px] text-ink-500">Lines beginning with an ISO timestamp become timeline entries; other lines are kept as undated notes.</span>
          </label>

          <div className="mb-3">
            <span className="label mb-1.5 block">Session evidence to include</span>
            {artifacts.length === 0 ? (
              <div className="rounded-xl border border-dashed border-white/10 bg-white/[0.015] px-3 py-3 text-[11.5px] leading-relaxed text-ink-400">
                No analysis artifacts in this session yet. Add manual findings below, or run the <Link to="/security-analysis" className="text-electric-300 hover:text-electric-200">code analysis</Link>, <Link to="/digital-forensics" className="text-electric-300 hover:text-electric-200">forensics</Link> or <Link to="/network-security" className="text-electric-300 hover:text-electric-200">network review</Link> first to pull their findings in automatically.
              </div>
            ) : (
              <div className="space-y-1.5">
                {artifacts.map((a) => {
                  const checked = selected.includes(a.id);
                  return (
                    <label key={a.id} className={cls('flex cursor-pointer items-start gap-2.5 rounded-xl border px-3 py-2.5 transition', checked ? 'border-electric-400/35 bg-electric-500/[0.05]' : 'border-white/[0.06] bg-white/[0.015] hover:border-white/15')}>
                      <input type="checkbox" checked={checked} onChange={() => toggleArtifact(a.id)} className="mt-0.5 h-3.5 w-3.5 accent-electric-500" />
                      <span className="min-w-0 flex-1">
                        <span className="flex flex-wrap items-center gap-1.5 text-[12px] font-medium text-ink-100"><span className="text-electric-300">{KIND_ICON[a.kind] || <FileText size={13} />}</span>{a.title}<span className="chip border-white/10 bg-white/[0.03] text-[9px] text-ink-400">{a.kind}</span></span>
                        <span className="mt-0.5 block text-[10.5px] leading-snug text-ink-400">{a.summary}</span>
                      </span>
                    </label>
                  );
                })}
              </div>
            )}
          </div>

          <div className="mb-4">
            <span className="label mb-1.5 block">Add a manual finding</span>
            <div className="grid gap-2 sm:grid-cols-[1fr_110px]">
              <input className="input" value={mfTitle} onChange={(e) => setMfTitle(e.target.value)} maxLength={140} placeholder="Finding title" />
              <select className="input" value={mfSeverity} onChange={(e) => setMfSeverity(e.target.value)} aria-label="Manual finding severity">
                {['critical', 'high', 'medium', 'low'].map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </div>
            <div className="mt-2 flex gap-2">
              <input className="input flex-1" value={mfDetail} onChange={(e) => setMfDetail(e.target.value)} maxLength={500} placeholder="Detail (optional) — what did you observe?" />
              <button type="button" onClick={addManual} disabled={!mfTitle.trim()} className="btn-ghost btn-sm shrink-0"><Plus size={13} /> Add</button>
            </div>
            {manualFindings.length > 0 && (
              <ul className="mt-2 space-y-1">
                {manualFindings.map((m, i) => (
                  <li key={i} className="flex items-start gap-2 rounded-lg border border-white/[0.06] bg-white/[0.02] px-2.5 py-1.5 text-[11px] text-ink-300">
                    <SeverityBadge severity={m.severity} dot={false} />
                    <span className="min-w-0 flex-1"><span className="font-medium text-ink-100">{m.title}</span>{m.detail ? ` — ${m.detail}` : ''}</span>
                    <button type="button" onClick={() => setManualFindings((prev) => prev.filter((_, idx) => idx !== i))} className="text-ink-500 hover:text-danger" aria-label="Remove manual finding"><Trash2 size={12} /></button>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {error && <p className="mb-3 text-[12px] text-danger">{error}</p>}
          <button type="button" onClick={generate} disabled={loading || !title.trim()} className="btn-gold w-full">
            {loading ? <Spinner size={15} /> : <Siren size={15} />}
            {loading ? 'Organising evidence…' : 'Generate incident report'}
          </button>
          <p className="mt-2 text-center text-[10.5px] leading-snug text-ink-500">Output is a draft report saved to Reports. All actions inside are recommendations requiring human approval.</p>
        </Panel>

        {/* Result */}
        {!result ? (
          <EmptyState icon={<Siren size={22} />} title="No incident report generated yet" text="Fill in the intake form using findings from this session or your own observations. NEXA will structure the evidence, assess impact areas, build a timeline, map containment recommendations and leave every decision to a named human. It will not claim actions were taken." className="min-h-[420px]" />
        ) : (
          <div id="incident-result" className="min-w-0 scroll-mt-24 space-y-4">
            <Panel className="p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="chip border-warn/30 bg-warn/10 text-[10px] text-[#ffc777]"><Clock3 size={11} /> Draft · pending human approval</span>
                    <SeverityBadge severity={result.severity} />
                  </div>
                  <h2 className="mt-2 text-[19px] font-semibold tracking-tight text-white">{result.title}</h2>
                  <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10.5px] text-ink-400">
                    <span>{result.incidentId}</span>
                    <span>generated {result.createdAt}</span>
                    {savedReportId && <span>saved as {savedReportId}</span>}
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button type="button" className="btn-ghost btn-sm" onClick={() => askNexa(`Explain the incident report "${result.title}" and the key findings behind it.`)}><MessageSquareText size={13} /> Ask NEXA</button>
                  <button type="button" className="btn-ghost btn-sm" onClick={() => downloadFile(`${result.incidentId.toLowerCase()}-report.md`, result.markdown)}><Download size={13} /> Download .md</button>
                  <Link to="/reports" className="btn-gold btn-sm"><FileText size={13} /> Open in Reports</Link>
                </div>
              </div>
              <div className="mt-4 rounded-xl border border-warn/25 bg-warn/[0.06] px-3.5 py-3 text-[11.5px] leading-relaxed text-ink-200">
                <span className="font-semibold text-[#ffc777]">Nothing has been executed.</span> This report organises supplied evidence and maps recommendations. Containment, eradication, notification and recovery actions require explicit approval by a named human with authority.
              </div>
              <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
                <div className="stat-card"><div className="label">Evidence items</div><div className="mt-1.5 text-[19px] font-semibold text-white">{result.evidence.length}</div></div>
                <div className="stat-card"><div className="label">Timeline entries</div><div className="mt-1.5 text-[19px] font-semibold text-white">{result.timeline.length}</div></div>
                <div className="stat-card"><div className="label">Impact areas</div><div className="mt-1.5 text-[19px] font-semibold text-white">{result.impact.areas.length}</div></div>
                <div className="stat-card"><div className="label">Approval items</div><div className="mt-1.5 text-[19px] font-semibold text-[#ffc777]">{approvalCount} pending</div></div>
              </div>
            </Panel>

            <TabBar
              tabs={[
                { id: 'overview', label: 'Overview & impact', icon: <Info size={14} /> },
                { id: 'timeline', label: 'Timeline', icon: <Clock3 size={14} />, badge: result.timeline.length },
                { id: 'evidence', label: 'Evidence', icon: <FileText size={14} />, badge: result.evidence.length },
                { id: 'actions', label: 'Containment & recovery', icon: <ShieldAlert size={14} /> },
                { id: 'approval', label: 'Approval gate', icon: <UserCheck size={14} /> },
              ]}
              active={tab}
              onChange={setTab}
            />

            {tab === 'overview' && (
              <Panel className="space-y-5 p-5">
                <div>
                  <div className="label mb-1.5">Incident overview</div>
                  <p className="text-[12.5px] leading-relaxed text-ink-200">{result.overview.summary}</p>
                </div>
                <div className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3.5">
                  <div className="label mb-1.5">Severity rationale</div>
                  <p className="text-[12px] leading-relaxed text-ink-300">{result.severityRationale}</p>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {Object.entries(result.severityCounts).filter(([, n]) => n > 0).map(([s, n]) => (
                      <span key={s} className="inline-flex items-center gap-1.5 text-[10.5px] text-ink-400"><SeverityBadge severity={s} /> × {n}</span>
                    ))}
                  </div>
                </div>
                <div>
                  <div className="label mb-2">Potential impact areas</div>
                  <div className="space-y-2">
                    {result.impact.areas.map((a: any, i: number) => (
                      <div key={i} className="rounded-xl border border-white/[0.06] bg-white/[0.02] px-3.5 py-2.5">
                        <div className="flex items-start justify-between gap-3">
                          <div className="text-[12.5px] font-semibold text-ink-100">{a.area}</div>
                          <span className="shrink-0 font-mono text-[10px] text-ink-500">confidence {Math.round((a.confidence || 0) * 100)}%</span>
                        </div>
                        <p className="mt-1 text-[11.5px] leading-relaxed text-ink-400">{a.why}</p>
                        {a.relatedFindings?.length > 0 && <p className="mt-1 text-[10.5px] text-ink-500">Related: {a.relatedFindings.join('; ')}</p>}
                      </div>
                    ))}
                  </div>
                </div>
                <div>
                  <div className="label mb-2">Unknowns and limits of this assessment</div>
                  <ul className="space-y-1.5">
                    {result.impact.unknowns.map((u, i) => (
                      <li key={i} className="flex items-start gap-2 text-[11.5px] leading-relaxed text-ink-300"><AlertTriangle size={12} className="mt-0.5 shrink-0 text-warn" />{u}</li>
                    ))}
                  </ul>
                </div>
                <Callout tone="honesty" icon={<Info size={14} />}>
                  This report is only as complete as the evidence supplied. It does not confirm compromise, attribution or business impact beyond what is referenced.
                </Callout>
              </Panel>
            )}

            {tab === 'timeline' && (
              <Panel className="p-5">
                <div className="mb-3 flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><Clock3 size={14} className="text-electric-300" /> Timeline <span className="text-ink-500">({result.timeline.length})</span></div>
                <ol className="space-y-0 border-l border-white/[0.08]">
                  {result.timeline.map((t: any) => (
                    <li key={t.seq} className="relative flex gap-3 pb-3.5 pl-5 last:pb-0">
                      <span className={cls('absolute -left-[5px] top-1.5 h-[9px] w-[9px] rounded-full border-2 border-navy-900', t.timestamp ? 'bg-electric-400' : 'bg-ink-500')} />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                          <span className="font-mono text-[10.5px] text-electric-300">{t.timestamp ? String(t.timestamp).replace('T', ' ').replace('.000Z', 'Z') : 'undated'}</span>
                          {t.generated && <span className="chip border-gold-500/25 bg-gold-500/[0.05] text-[9px] text-gold-300">generated by analysis</span>}
                          {t.approximate && <span className="chip border-white/10 bg-white/[0.03] text-[9px] text-ink-400">from note</span>}
                        </div>
                        <div className="mt-0.5 text-[12px] font-medium leading-snug text-ink-100">{t.event}</div>
                        <div className="mt-0.5 text-[10.5px] text-ink-500">Source: {t.source}</div>
                      </div>
                    </li>
                  ))}
                </ol>
              </Panel>
            )}

            {tab === 'evidence' && (
              <Panel className="p-5">
                <div className="mb-3 flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><FileText size={14} className="text-gold-300" /> Evidence register <span className="text-ink-500">({result.evidence.length})</span></div>
                <div className="space-y-2">
                  {result.evidence.map((ev: any) => (
                    <div key={ev.evidenceId} className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[10px] text-gold-300">{ev.evidenceId}</span>
                        <SeverityBadge severity={ev.severity} />
                        <span className="text-[12px] font-semibold text-ink-100">{ev.title}</span>
                        <span className="ml-auto chip border-white/10 bg-white/[0.03] text-[9.5px] text-ink-400">{ev.type}</span>
                      </div>
                      <div className="mt-1 text-[10.5px] text-ink-400">{ev.category} · source: <span className="font-mono">{ev.file ? `${ev.file}${ev.line ? `:${ev.line}` : ''}` : ev.source}</span>{ev.confidence !== undefined && ev.confidence !== null ? ` · confidence ${Math.round(ev.confidence * 100)}%` : ''}</div>
                      {ev.detail && <p className="mt-1.5 text-[11.5px] leading-relaxed text-ink-300">{ev.detail}</p>}
                      {ev.remediation && <p className="mt-1.5 text-[11px] leading-relaxed text-safe/90"><span className="font-semibold">Suggested remediation:</span> {ev.remediation}</p>}
                    </div>
                  ))}
                </div>
              </Panel>
            )}

            {tab === 'actions' && (
              <div className="space-y-4">
                <Panel className="p-5">
                  <div className="mb-1 flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><Flame size={14} className="text-danger" /> Containment recommendations — immediate</div>
                  <p className="mb-3 text-[11px] text-ink-400">All actions below are <strong className="text-ink-200">recommended only</strong>. They require human approval and have not been executed.</p>
                  <div className="space-y-2">
                    {result.containment.immediate.map((r: any, i: number) => (
                      <div key={i} className="rounded-xl border border-danger/15 bg-danger/[0.03] px-3.5 py-2.5">
                        <div className="flex items-start gap-2.5">
                          <span className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border border-warn/50 bg-warn/10" />
                          <div>
                            <div className="text-[12px] font-medium leading-snug text-ink-100">{r.action}</div>
                            <div className="mt-0.5 text-[10.5px] leading-snug text-ink-400">{r.rationale}</div>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </Panel>
                <Panel className="p-5">
                  <div className="mb-3 flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><ShieldAlert size={14} className="text-gold-300" /> Short-term containment &amp; hardening</div>
                  <div className="space-y-2">
                    {result.containment.shortTerm.map((r: any, i: number) => (
                      <div key={i} className="rounded-xl border border-white/[0.06] bg-white/[0.02] px-3.5 py-2.5">
                        <div className="flex items-start gap-2.5">
                          <span className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border border-warn/50 bg-warn/10" />
                          <div>
                            <div className="text-[12px] font-medium leading-snug text-ink-100">{r.action}</div>
                            <div className="mt-0.5 text-[10.5px] leading-snug text-ink-400">{r.rationale}</div>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </Panel>
                <Panel className="p-5">
                  <div className="mb-3 flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><RefreshCw size={14} className="text-safe" /> Eradication and recovery</div>
                  <ol className="list-decimal space-y-1.5 pl-5 text-[12px] leading-relaxed text-ink-300 marker:text-gold-500/80">
                    {result.eradicationRecovery.map((r, i) => <li key={i}>{r}</li>)}
                  </ol>
                </Panel>
                <Panel className="p-5">
                  <div className="mb-1 flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><Scale size={14} className="text-electric-300" /> Lessons learned — discussion prompts</div>
                  <p className="mb-3 text-[11px] text-ink-400">To be completed with the incident team after recovery. These are prompts, not findings.</p>
                  <div className="space-y-2">
                    {result.lessonsLearned.map((l: any, i: number) => (
                      <div key={i} className="rounded-lg border border-white/[0.05] bg-white/[0.02] px-3 py-2 text-[11.5px] leading-relaxed text-ink-300">{l.prompt}</div>
                    ))}
                  </div>
                </Panel>
              </div>
            )}

            {tab === 'approval' && (
              <Panel className="p-5">
                <div className="mb-2 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><UserCheck size={16} className="text-warn" /> Human approval gate</div>
                <p className="text-[12px] leading-relaxed text-ink-300">{result.humanApproval.note}</p>
                <div className="mt-4 space-y-2">
                  {result.humanApproval.checklist.map((c: any, i: number) => (
                    <div key={i} className="flex items-center gap-2.5 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3.5 py-2.5">
                      <span className="h-4 w-4 shrink-0 rounded border border-warn/45 bg-warn/10" />
                      <span className="flex-1 text-[12px] text-ink-200">{c.item}</span>
                      <StatusPill status="pending" label="pending" />
                    </div>
                  ))}
                </div>
                <div className="mt-4 grid gap-3 rounded-xl border border-white/[0.06] bg-navy-950/50 p-4 text-[12px] text-ink-300 sm:grid-cols-2">
                  <div><div className="label mb-1">Prepared by</div><div className="font-medium text-ink-100">{result.overview.analyst}</div></div>
                  <div><div className="label mb-1">Reviewer / incident commander</div><div className="border-b border-white/15 pb-1 text-ink-500">Signature / name</div></div>
                  <div><div className="label mb-1">Decision</div><div className="border-b border-white/15 pb-1 text-ink-500">Approve / reject with rationale</div></div>
                  <div><div className="label mb-1">Date (UTC)</div><div className="border-b border-white/15 pb-1 text-ink-500">YYYY-MM-DD HH:MM</div></div>
                </div>
                <Callout tone="warning" className="mt-4">
                  Until every checklist item is completed by a named human, this report must remain in <strong className="text-ink-100">draft</strong> status. Do not treat generated recommendations as authorisation.
                </Callout>
              </Panel>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
