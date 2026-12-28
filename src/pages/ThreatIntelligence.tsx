import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  ChevronDown,
  Copy,
  Crosshair,
  Database,
  Download,
  FileText,
  Globe2,
  Hash,
  Info,
  Link2,
  MessageSquareText,
  Network,
  Radar,
  Save,
  Server,
  ShieldAlert,
  Sparkles,
  Wifi,
} from 'lucide-react';
import { api, copyText, downloadFile } from '../lib/api';
import { useApp } from '../lib/AppContext';
import type { ThreatAnalysis } from '../lib/types';
import { Markdown } from '../components/Markdown';
import { Callout, ConfidenceBar, CopyButton, EmptyState, Panel, SectionTitle, StatCard, cls, Spinner } from '../components/ui';

const TYPE_META: Record<string, { label: string; color: string; icon: React.ReactNode }> = {
  url: { label: 'URL', color: '#3ddc97', icon: <Link2 size={13} /> },
  domain: { label: 'Domain', color: '#56b4ff', icon: <Globe2 size={13} /> },
  ipv4: { label: 'IPv4', color: '#e6c66f', icon: <Server size={13} /> },
  sha256: { label: 'SHA-256', color: '#c39bff', icon: <Hash size={13} /> },
  sha1: { label: 'SHA-1', color: '#c39bff', icon: <Hash size={13} /> },
  md5: { label: 'MD5', color: '#c39bff', icon: <Hash size={13} /> },
  email: { label: 'Email', color: '#8fd0ff', icon: <BookOpen size={13} /> },
  cve: { label: 'CVE', color: '#a7b6d4', icon: <AlertTriangle size={13} /> },
};

function typeMeta(type: string) {
  return TYPE_META[type] || { label: type, color: '#a7b6d4', icon: <Crosshair size={13} /> };
}

function RelationshipGraph({ nodes, edges }: { nodes: any[]; edges: any[] }) {
  const shown = nodes.slice(0, 10);
  const W = 420;
  const H = 310;
  const cx = W / 2;
  const cy = H / 2;
  const rx = 150;
  const ry = 108;
  const positions = new Map<string, { x: number; y: number }>();
  shown.forEach((n, i) => {
    const angle = (i / Math.max(1, shown.length)) * Math.PI * 2 - Math.PI / 2;
    positions.set(n.id, { x: cx + Math.cos(angle) * rx, y: cy + Math.sin(angle) * ry });
  });
  const visibleEdges = edges.filter((e) => positions.has(e.from) && positions.has(e.to));
  return (
    <div>
      <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full" role="img" aria-label="Indicator relationship graph">
        <defs>
          <radialGradient id="ti-bg" cx="50%" cy="50%" r="60%">
            <stop offset="0%" stopColor="rgba(46,139,255,0.08)" />
            <stop offset="100%" stopColor="rgba(46,139,255,0)" />
          </radialGradient>
        </defs>
        <rect width={W} height={H} fill="url(#ti-bg)" rx="16" />
        <circle cx={cx} cy={cy} r="118" fill="none" stroke="rgba(120,150,220,0.12)" strokeDasharray="2 7" />
        <circle cx={cx} cy={cy} r="66" fill="none" stroke="rgba(212,175,55,0.12)" strokeDasharray="3 8" />
        {visibleEdges.map((e, i) => {
          const a = positions.get(e.from)!;
          const b = positions.get(e.to)!;
          const mx = (a.x + b.x) / 2;
          const my = (a.y + b.y) / 2 - 10;
          return (
            <g key={i}>
              <path d={`M ${a.x} ${a.y} Q ${mx} ${my} ${b.x} ${b.y}`} fill="none" stroke={e.origin === 'bundled-dataset' ? 'rgba(230,198,111,0.55)' : e.origin === 'structural' ? 'rgba(86,180,255,0.5)' : 'rgba(167,182,212,0.3)'} strokeWidth="1.2" strokeDasharray={e.origin === 'submission-context' ? '4 4' : 'none'} />
              <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 5} textAnchor="middle" fontSize="7" fill="rgba(167,182,212,0.75)" className="font-sans">
                {e.relation.replace(/-/g, ' ')}
              </text>
            </g>
          );
        })}
        {shown.map((n) => {
          const pos = positions.get(n.id)!;
          const meta = typeMeta(n.type);
          const label = n.id.length > 24 ? `${n.id.slice(0, 21)}…` : n.id;
          return (
            <g key={n.id}>
              <title>{`${n.id}\nType: ${meta.label}\nConfidence: ${Math.round(n.confidence * 100)}%${n.datasetMatch ? '\nMatched synthetic dataset' : ''}`}</title>
              <circle cx={pos.x} cy={pos.y} r={n.datasetMatch ? 11 : 9} fill="rgba(7,12,24,0.95)" stroke={meta.color} strokeWidth={n.datasetMatch ? 1.8 : 1.2} />
              <circle cx={pos.x} cy={pos.y} r={4} fill={meta.color} />
              <text x={pos.x} y={pos.y + 24} textAnchor="middle" fontSize="7.5" fill="#cfdaf0" className="font-mono">
                {label}
              </text>
            </g>
          );
        })}
        {shown.length === 0 && (
          <text x={cx} y={cy} textAnchor="middle" fontSize="11" fill="#7c8dae" className="font-sans">
            No indicators to map
          </text>
        )}
      </svg>
      {nodes.length > 10 && <p className="mt-1 text-center text-[10px] text-ink-500">Showing 10 of {nodes.length} nodes in the graph. All indicators are listed on this page and in the report.</p>}
    </div>
  );
}

export default function ThreatIntelligence() {
  const { askNexa, bumpData, toast } = useApp();
  const [meta, setMeta] = useState<any>(null);
  const [datasetIndicators, setDatasetIndicators] = useState<any[]>([]);
  const [text, setText] = useState('');
  const [live, setLive] = useState(false);
  const [result, setResult] = useState<ThreatAnalysis | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedReportId, setSavedReportId] = useState<string | null>(null);
  const [showReport, setShowReport] = useState(false);

  useEffect(() => {
    api
      .get<{ meta: any; indicators: any[] }>('/api/threat/dataset')
      .then((d) => {
        setMeta(d.meta);
        setDatasetIndicators(d.indicators);
        setText((prev) => prev || d.meta.sampleInput || '');
      })
      .catch(() => setError('Could not load the bundled threat dataset metadata.'));
  }, []);

  const analyze = async () => {
    if (!text.trim()) {
      toast('Enter at least one indicator or the sample bundle.', 'error');
      return;
    }
    setLoading(true);
    setError(null);
    setSavedReportId(null);
    try {
      const res = await api.post<ThreatAnalysis>('/api/threat/analyze', { text, live });
      setResult(res);
      window.setTimeout(() => document.getElementById('threat-results')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 160);
      bumpData();
      toast(`Parsed ${res.indicators.length} indicator(s); ${res.summary.datasetMatches} matched the synthetic dataset.`, res.indicators.length ? 'success' : 'error');
    } catch (e: any) {
      setError(e?.message || 'Threat analysis failed.');
      toast(e?.message || 'Threat analysis failed.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const saveReport = async () => {
    if (!result) return;
    try {
      const res = await api.post<{ report: any }>('/api/reports', {
        kind: 'threat',
        title: result.report.title,
        summary: `${result.indicators.length} indicator(s) assessed · ${result.summary.datasetMatches} synthetic dataset match(es) · live DNS ${result.liveEnrichmentRequested ? 'requested' : 'not requested'}`,
        markdown: result.report.markdown,
        data: { analysisId: result.analysisId, liveEnrichmentRequested: result.liveEnrichmentRequested, indicatorCount: result.indicators.length },
        createdBy: 'NEXA threat workspace',
        tags: ['threat-intelligence', result.liveEnrichmentRequested ? 'live-dns' : 'local-only', 'synthetic-dataset'],
      });
      setSavedReportId(res.report.id);
      bumpData();
      toast(`Threat report saved as ${res.report.id}.`, 'success');
    } catch (e: any) {
      toast(e?.message || 'Could not save report.', 'error');
    }
  };

  const copyReport = async () => {
    if (!result) return;
    const ok = await copyText(result.report.markdown);
    toast(ok ? 'Report markdown copied to clipboard.' : 'Clipboard unavailable in this browser.', ok ? 'success' : 'error');
  };

  const graphSummary = useMemo<{ nodes: any[]; edges: any[]; note: string }>(() => result?.relationships || { nodes: [], edges: [], note: '' }, [result]);

  return (
    <div className="space-y-6">
      <SectionTitle
        eyebrow="Cyber Intelligence Centre · E"
        title="Threat Intelligence Workspace"
        subtitle="Turn pasted indicators into validated, scored and connected intelligence — with total honesty about what is local, what is synthetic and what requires a live feed."
      />

      <Callout tone="gold" icon={<Database size={15} />} title="Synthetic dataset — not operational threat intelligence">
        {meta ? (
          <>
            <strong className="text-ink-100">{meta.name}</strong> ({meta.type}). {meta.disclaimer}
          </>
        ) : (
          'The bundled campaign is synthetic demonstration data using reserved documentation ranges and .example domains. It is not derived from real telemetry.'
        )}
      </Callout>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.05fr)_minmax(0,0.95fr)]">
        {/* Input */}
        <Panel className="p-4 sm:p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="label text-gold-400/90">Indicators to assess</div>
              <p className="mt-1 text-[12px] text-ink-400">IPs, domains, URLs, hashes, emails or CVE IDs — plain or defanged (<span className="font-mono text-[10.5px]">hxxp</span>, <span className="font-mono text-[10.5px]">[.]</span>, <span className="font-mono text-[10.5px]">[@]</span>).</p>
            </div>
            <button type="button" className="btn-subtle btn-sm" onClick={() => setText(meta?.sampleInput || '')}><Sparkles size={13} /> Load sample bundle</button>
          </div>
          <textarea value={text} onChange={(e) => setText(e.target.value)} rows={8} className="input-mono min-h-[170px] resize-y" maxLength={20000} placeholder="Paste indicators here, one per line or separated by spaces…" aria-label="Indicators" />
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            <span className="label mr-1">Try</span>
            {datasetIndicators.slice(0, 5).map((d: any) => (
              <button
                key={d.indicator}
                type="button"
                onClick={() => {
                  const value = d.type === 'sha256' ? d.indicator : d.indicator.replace(/^https?:\/\//, (m: string) => (m === 'https://' ? 'hxxps://' : 'hxxp://')).replace(/\./g, '[.]');
                  setText((prev) => `${prev.trimEnd()}${prev.trim() ? '\n' : ''}${value}`);
                }}
                className="chip max-w-full border-white/10 bg-white/[0.025] text-[10px] text-ink-300 transition hover:border-electric-400/40 hover:text-white"
                title={`Add ${d.label}`}
              >
                + {d.type}
              </button>
            ))}
          </div>
          <label className="mt-4 flex cursor-pointer items-start gap-2.5 rounded-xl border border-white/[0.07] bg-white/[0.02] px-3 py-2.5">
            <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} className="mt-0.5 h-3.5 w-3.5 accent-gold-500" />
            <span>
              <span className="flex items-center gap-1.5 text-[12px] font-medium text-ink-100"><Wifi size={13} className="text-electric-300" /> Attempt live DNS resolution (optional, uses your network)</span>
              <span className="mt-0.5 block text-[11px] leading-relaxed text-ink-400">Resolves public domains (A/AAAA) and reverse-resolves public IPv4 addresses via the system resolver. Reserved and synthetic ranges are always skipped. DNS only — no HTTP requests, reputation lookups or port scans. Without this, analysis is fully offline.</span>
            </span>
          </label>
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
            <div className="text-[10.5px] text-ink-500">{text.length.toLocaleString()} / 20,000 characters · {text.split(/\n/).filter((l) => l.trim()).length} non-empty line(s)</div>
            <button type="button" onClick={analyze} disabled={loading || !text.trim()} className="btn-gold btn-sm">
              {loading ? <Spinner size={13} /> : <Radar size={14} />}
              {loading ? 'Analysing indicators…' : 'Analyse indicators'}
            </button>
          </div>
          {error && <p className="mt-3 text-[12px] text-danger">{error}</p>}
        </Panel>

        {/* Dataset */}
        <Panel className="p-4 sm:p-5">
          <div className="mb-3 flex items-center justify-between gap-2">
            <div>
              <div className="label text-gold-400/90">Bundled dataset</div>
              <h3 className="mt-1 flex items-center gap-2 text-[14px] font-semibold text-white">{meta?.name || 'SAMPLE-CAMPAIGN-01 “GoldFox”'} <span className="chip border-gold-500/25 bg-gold-500/[0.06] text-[9px] text-gold-300">synthetic</span></h3>
            </div>
            <Crosshair size={18} className="text-ink-500" />
          </div>
          <div className="space-y-1.5">
            {datasetIndicators.map((d: any) => (
              <div key={d.indicator} className="flex items-start gap-2 rounded-lg border border-white/[0.05] bg-white/[0.015] px-2.5 py-2">
                <span className="mt-1 shrink-0" style={{ color: typeMeta(d.type).color }}>{typeMeta(d.type).icon}</span>
                <div className="min-w-0 flex-1">
                  <div className="break-anywhere font-mono text-[10.5px] text-ink-200">{d.indicator}</div>
                  <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10px] text-ink-400">
                    <span className="rounded bg-white/[0.05] px-1.5 py-0.5 text-gold-300">{d.role}</span>
                    {d.label}
                  </div>
                </div>
              </div>
            ))}
          </div>
          <div className="mt-3 border-t border-white/[0.06] pt-3 text-[11px] leading-relaxed text-ink-400">
            <strong className="text-ink-200">What is real here:</strong> parsing, refanging, validation, confidence-factor arithmetic, relationship graph construction and optional DNS are local and real. <strong className="text-ink-200">What is not:</strong> the campaign mapping and roles above are invented training data. No commercial feed, passive DNS, WHOIS or reputation service is connected.
          </div>
        </Panel>
      </div>

      {loading && !result && <Panel className="flex items-center gap-3 p-6 text-[13px] text-ink-300"><Spinner className="text-electric-300" /> Extracting, classifying and scoring indicators{live ? ' (including optional DNS lookups)' : ''}…</Panel>}

      {result && (
        <div id="threat-results" className="scroll-mt-24 space-y-5">
          {/* Summary */}
          <Panel className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <div className="label text-gold-400/90">Assessment summary</div>
                <h3 className="mt-1 text-[16px] font-semibold text-white">{result.indicators.length} indicator{result.indicators.length === 1 ? '' : 's'} assessed</h3>
                <p className="mt-1 max-w-xl text-[11.5px] leading-relaxed text-ink-400">{result.summary.note} Live DNS: {result.liveEnrichmentRequested ? (result.summary.liveLookupsAttempted > 0 ? `${result.summary.liveLookupsAttempted} lookup(s) attempted` : 'requested — none eligible') : 'not requested (offline)'}. Parsing, scoring and relationships are deterministic and local.</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button type="button" className="btn-ghost btn-sm" onClick={() => askNexa('Explain the findings from the threat indicator analysis.')}><MessageSquareText size={13} /> Ask NEXA</button>
                <button type="button" className="btn-ghost btn-sm" onClick={saveReport}>{savedReportId ? <CheckCircle2 size={13} className="text-safe" /> : <Save size={13} />}{savedReportId ? `Saved ${savedReportId}` : 'Save report'}</button>
              </div>
            </div>
            <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              <StatCard label="Indicators parsed" value={result.summary.totalIndicators} hint={Object.entries(result.summary.byType || {}).map(([k, v]) => `${v} ${k}`).join(' · ')} accent="blue" />
              <StatCard label="Synthetic dataset matches" value={result.summary.datasetMatches} hint="Bundled training data only" accent="gold" />
              <StatCard label="Average confidence" value={`${Math.round((result.summary.averageConfidence || 0) * 100)}%`} hint="Local evidence support — not malice probability" accent="slate" />
              <StatCard label="Live DNS lookups" value={result.summary.liveLookupsAttempted} hint={result.liveEnrichmentRequested ? 'Requested for eligible public indicators' : 'Not requested'} accent="green" />
            </div>
          </Panel>

          <div className="grid gap-5 xl:grid-cols-[minmax(0,1.05fr)_minmax(0,0.95fr)]">
            {/* Indicators */}
            <div className="min-w-0 space-y-2.5">
              <div className="flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><Crosshair size={14} className="text-gold-300" /> Indicator detail</div>
              {result.indicators.length === 0 && <EmptyState icon={<Crosshair size={20} />} title="No indicators were extracted" text="The text did not contain any recognisable IPs, domains, URLs, hashes, emails or CVE IDs. Check for typos or paste the sample bundle." />}
              {result.indicators.map((i: any) => {
                const tm = typeMeta(i.type);
                return (
                  <Panel key={i.id} className="p-4">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span className="inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 font-mono text-[9.5px] uppercase" style={{ borderColor: `${tm.color}44`, color: tm.color, backgroundColor: `${tm.color}10` }}>
                            {tm.icon} {tm.label}
                          </span>
                          {i.synthetic && <span className="chip border-gold-500/25 bg-gold-500/[0.06] text-[9.5px] text-gold-300">synthetic / reserved</span>}
                          {!i.valid && <span className="chip border-danger/30 bg-danger/10 text-[9.5px] text-danger">invalid syntax</span>}
                        </div>
                        <div className="mt-2 break-anywhere font-mono text-[12px] text-ink-100">{i.defanged}</div>
                        <div className="mt-1 text-[11px] leading-snug text-ink-400">{i.classification}</div>
                      </div>
                      <div className="shrink-0 text-right">
                        <div className="label mb-1">Confidence</div>
                        <ConfidenceBar value={i.confidence} />
                      </div>
                    </div>
                    <div className="mt-2.5 rounded-lg border border-white/[0.05] bg-white/[0.02] px-3 py-2 text-[11.5px] leading-relaxed text-ink-300">{i.assessment}</div>
                    {i.datasetMatch && (
                      <div className="mt-2 rounded-lg border border-gold-500/20 bg-gold-500/[0.04] px-3 py-2">
                        <div className="text-[11px] font-semibold text-gold-300">Synthetic dataset match · {i.datasetMatch.role} · {Math.round(i.datasetMatch.datasetConfidence * 100)}%</div>
                        <div className="mt-0.5 text-[11px] leading-relaxed text-ink-300">{i.datasetMatch.context}</div>
                      </div>
                    )}
                    <details className="group mt-2.5">
                      <summary className="flex cursor-pointer list-none items-center gap-1.5 text-[11px] font-medium text-electric-300 hover:text-electric-200">
                        <ChevronDown size={12} className="transition-transform group-open:rotate-180" /> Confidence factors, sources &amp; enrichment
                      </summary>
                      <div className="mt-2 space-y-2 rounded-lg border border-white/[0.06] bg-navy-950/50 px-3 py-2.5">
                        <div>
                          <div className="label mb-1">Scoring transparency</div>
                          <ul className="space-y-0.5">
                            {(i.confidenceFactors || []).map((f: any, idx: number) => (
                              <li key={idx} className="flex items-start justify-between gap-3 text-[11px] text-ink-300">
                                <span>{f.label}</span>
                                <span className={cls('shrink-0 font-mono text-[10.5px]', f.delta > 0 ? 'text-safe' : f.delta < 0 ? 'text-warn' : 'text-ink-500')}>{f.delta > 0 ? '+' : ''}{Math.round(f.delta * 100)}%</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                        <div>
                          <div className="label mb-1">Sources consulted</div>
                          <div className="flex flex-wrap gap-1.5">
                            {(i.sources || []).map((s: any, idx: number) => (
                              <span key={idx} className={cls('chip text-[9.5px]', s.type === 'live-dns' ? 'border-electric-400/25 bg-electric-500/[0.06] text-electric-300' : s.type === 'local-dataset' ? 'border-gold-500/25 bg-gold-500/[0.06] text-gold-300' : 'border-white/10 bg-white/[0.03] text-ink-300')}>
                                {s.name}{s.status ? ` · ${s.status}` : ''}
                              </span>
                            ))}
                          </div>
                        </div>
                        {i.live && (
                          <div className="text-[11px] leading-snug text-ink-300">
                            <span className="font-semibold text-ink-100">Live DNS:</span> <span className="font-mono text-[10.5px]">{i.live.status}</span> — {i.live.detail}
                          </div>
                        )}
                        <CopyButton text={i.value} label="Copy indicator" />
                      </div>
                    </details>
                  </Panel>
                );
              })}
            </div>

            {/* Graph + campaigns */}
            <div className="min-w-0 space-y-4">
              <Panel className="p-4">
                <div className="mb-2 flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><Network size={14} className="text-electric-300" /> Relationship graph</div>
                  <span className="text-[10px] text-ink-500">{graphSummary.edges.length} edge(s) · {graphSummary.nodes.length} node(s)</span>
                </div>
                <RelationshipGraph nodes={graphSummary.nodes} edges={graphSummary.edges} />
                <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-[9.5px] text-ink-500">
                  <span className="inline-flex items-center gap-1"><span className="h-0.5 w-4 bg-gold-400/70" /> bundled synthetic relationship</span>
                  <span className="inline-flex items-center gap-1"><span className="h-0.5 w-4 bg-electric-400/70" /> structural (URL host / email domain)</span>
                  <span className="inline-flex items-center gap-1"><span className="h-0.5 w-4 border-t border-dashed border-ink-400" /> co-observed in submission</span>
                </div>
                <p className="mt-2 text-[10.5px] leading-relaxed text-ink-500">{graphSummary.note}</p>
              </Panel>

              <Panel className="p-4">
                <div className="mb-3 flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><Database size={14} className="text-gold-300" /> Campaign / dataset matches <span className="text-ink-500">({result.campaignMatches.length})</span></div>
                {result.campaignMatches.length === 0 ? (
                  <p className="text-[11.5px] leading-relaxed text-ink-400">No indicators matched the bundled synthetic campaign. Unmatched indicators are unclassified — that does not mean they are benign. Validate public indicators against authoritative feeds before acting.</p>
                ) : (
                  <div className="space-y-2">
                    <div className="rounded-lg border border-gold-500/25 bg-gold-500/[0.05] px-3 py-2 text-[11px] leading-relaxed text-ink-300">
                      <span className="font-semibold text-gold-300">{result.campaignMatches[0].campaignName}</span> — synthetic training campaign. {result.campaignMatches.length} of {result.indicators.length} submitted indicator(s) matched. Use for exercises only; do not block documentation ranges.
                    </div>
                    {result.campaignMatches.map((m: any, i: number) => (
                      <div key={i} className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2">
                        <div className="flex flex-wrap items-center gap-2 text-[10.5px]">
                          <span className="rounded bg-gold-500/10 px-1.5 py-0.5 font-medium text-gold-300">{m.role}</span>
                          <span className="font-mono text-[10px] text-ink-400 break-anywhere">{m.indicator}</span>
                        </div>
                        <div className="mt-1 text-[11.5px] font-medium text-ink-100">{m.label}</div>
                        <div className="mt-0.5 text-[11px] leading-snug text-ink-400">{m.context}</div>
                      </div>
                    ))}
                  </div>
                )}
              </Panel>
            </div>
          </div>

          {/* Report */}
          {result.report && (
            <Panel className="overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.06] p-4">
                <div>
                  <div className="label text-gold-400/90">Generated report</div>
                  <div className="mt-1 text-[13px] font-semibold text-white">{result.report.title}</div>
                  <div className="mt-0.5 text-[11px] text-ink-400">Deterministic markdown from the analysis above. Save it to Reports or export it now.</div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button type="button" className="btn-subtle btn-sm" onClick={() => setShowReport((v) => !v)}><FileText size={13} /> {showReport ? 'Hide report' : 'Preview report'}</button>
                  <button type="button" className="btn-subtle btn-sm" onClick={copyReport}><Copy size={13} /> Copy markdown</button>
                  <button type="button" className="btn-subtle btn-sm" onClick={() => downloadFile('nexa-threat-intelligence-report.md', result.report.markdown)}><Download size={13} /> Download .md</button>
                  <button type="button" className="btn-gold btn-sm" onClick={saveReport}>{savedReportId ? <CheckCircle2 size={13} /> : <Save size={13} />}{savedReportId ? 'Saved to Reports' : 'Save report'}</button>
                </div>
              </div>
              {showReport && (
                <div className="max-h-[520px] overflow-y-auto bg-navy-950/40 p-5">
                  <Markdown content={result.report.markdown} />
                </div>
              )}
            </Panel>
          )}

          <Callout tone="honesty" icon={<Info size={14} />}>
            <strong className="text-ink-100">Limitations:</strong> {result.engine.limitations.join(' ')}
          </Callout>
        </div>
      )}
    </div>
  );
}
