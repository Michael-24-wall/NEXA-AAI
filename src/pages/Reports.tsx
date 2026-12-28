import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ClipboardList,
  Copy,
  Download,
  FileJson,
  FileText,
  FlaskConical,
  Layers,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
  Trash2,
  Siren,
} from 'lucide-react';
import { api, copyText, downloadFile } from '../lib/api';
import { useApp } from '../lib/AppContext';
import type { ReportMeta } from '../lib/types';
import { Markdown } from '../components/Markdown';
import { Callout, EmptyState, Panel, SectionTitle, Spinner, cls } from '../components/ui';

const KIND_META: Record<string, { label: string; cls: string; icon: React.ReactNode }> = {
  incident: { label: 'Incident', cls: 'border-danger/30 bg-danger/[0.08] text-[#ff8a95]', icon: <Siren size={12} /> },
  research: { label: 'Research', cls: 'border-electric-400/30 bg-electric-500/[0.08] text-electric-300', icon: <FlaskConical size={12} /> },
  threat: { label: 'Threat intel', cls: 'border-gold-500/30 bg-gold-500/[0.07] text-gold-300', icon: <ShieldAlert size={12} /> },
  forensics: { label: 'Forensics', cls: 'border-safe/30 bg-safe/[0.07] text-safe', icon: <Search size={12} /> },
  learning: { label: 'Learning', cls: 'border-gold-500/30 bg-gold-500/[0.07] text-gold-300', icon: <FlaskConical size={12} /> },
  website: { label: 'Website', cls: 'border-electric-400/30 bg-electric-500/[0.08] text-electric-300', icon: <ShieldAlert size={12} /> },
  code: { label: 'Code', cls: 'border-white/15 bg-white/[0.04] text-ink-300', icon: <FileText size={12} /> },
  network: { label: 'Network', cls: 'border-white/15 bg-white/[0.04] text-ink-300', icon: <Layers size={12} /> },
  lab: { label: 'Lab', cls: 'border-white/15 bg-white/[0.04] text-ink-300', icon: <ClipboardList size={12} /> },
  general: { label: 'General', cls: 'border-white/15 bg-white/[0.04] text-ink-300', icon: <FileText size={12} /> },
};

function kindMeta(kind: string) {
  return KIND_META[kind] || KIND_META.general;
}

export default function Reports() {
  const { dataVersion, bumpData, toast } = useApp();
  const [reports, setReports] = useState<ReportMeta[]>([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState('all');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<ReportMeta | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadList = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.get<{ reports: ReportMeta[] }>('/api/reports');
      setReports(res.reports);
      setSelectedId((prev) => (prev && res.reports.some((r) => r.id === prev) ? prev : res.reports[0]?.id || null));
    } catch (e: any) {
      setError(e?.message || 'Could not load reports.');
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadList();
  }, [loadList, dataVersion]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    setDetailLoading(true);
    api
      .get<{ report: ReportMeta }>(`/api/reports/${encodeURIComponent(selectedId)}`)
      .then((d) => {
        if (!cancelled) setDetail(d.report);
      })
      .catch((e) => {
        if (!cancelled) toast(e?.message || 'Could not load the report.', 'error');
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId, toast]);

  const kindsPresent = useMemo(() => [...new Set(reports.map((r) => r.kind))], [reports]);
  const visible = reports.filter((r) => filter === 'all' || r.kind === filter);

  const remove = async (r: ReportMeta) => {
    if (!window.confirm(`Delete report "${r.title}"? This removes it from the local workspace store.`)) return;
    try {
      await api.del(`/api/reports/${encodeURIComponent(r.id)}`);
      toast('Report deleted.', 'success');
      if (selectedId === r.id) setSelectedId(null);
      bumpData();
      await loadList();
    } catch (e: any) {
      toast(e?.message || 'Could not delete the report.', 'error');
    }
  };

  const downloadMd = (r: ReportMeta) => downloadFile(`${r.id}-${r.kind}-report.md`, r.markdown || '');
  const downloadJson = (r: ReportMeta) => downloadFile(`${r.id}-${r.kind}-report.json`, JSON.stringify(r, null, 2), 'application/json');

  return (
    <div className="space-y-6">
      <SectionTitle
        eyebrow="Workspace outputs"
        title="Reports"
        subtitle="Every saved report lives in the local workspace store with its original markdown and structured data. Research and incident reports are saved automatically; threat, forensic and other reports can be saved from their workspaces."
        right={
          <>
            <button type="button" className="btn-ghost btn-sm" onClick={loadList}><RefreshCw size={13} /> Refresh</button>
            <Link to="/research-lab" className="btn-gold btn-sm"><Sparkles size={13} /> New research report</Link>
          </>
        }
      />

      {error && <Callout tone="danger" icon={<AlertTriangle size={14} />}>{error}</Callout>}

      <div className="flex flex-wrap items-center gap-1.5">
        <button type="button" onClick={() => setFilter('all')} className={cls('chip transition', filter === 'all' ? 'border-electric-400/50 bg-electric-500/15 text-white' : 'border-white/10 bg-white/[0.02] text-ink-400 hover:text-ink-200')}>
          All reports <span className="font-mono text-[10px] opacity-70">{reports.length}</span>
        </button>
        {kindsPresent.map((k) => {
          const m = kindMeta(k);
          const n = reports.filter((r) => r.kind === k).length;
          return (
            <button key={k} type="button" onClick={() => setFilter(k)} className={cls('chip transition', filter === k ? 'border-electric-400/50 bg-electric-500/15 text-white' : 'border-white/10 bg-white/[0.02] text-ink-400 hover:text-ink-200')}>
              {m.icon} {m.label} <span className="font-mono text-[10px] opacity-70">{n}</span>
            </button>
          );
        })}
      </div>

      {loading && reports.length === 0 ? (
        <Panel className="flex items-center justify-center gap-2 p-12 text-[12.5px] text-ink-400"><Spinner className="text-electric-300" /> Loading saved reports…</Panel>
      ) : reports.length === 0 ? (
        <EmptyState
          icon={<FileText size={22} />}
          title="No saved reports yet"
          text="Reports are created when you run the research workflow, generate an incident report, or choose “Save report” in the Threat Intelligence or Digital Forensics workspaces. Everything stays in your local workspace store."
          action={
            <div className="flex flex-wrap justify-center gap-2">
              <Link to="/research-lab" className="btn-gold btn-sm"><FlaskConical size={13} /> Run a research question</Link>
              <Link to="/incident-response" className="btn-ghost btn-sm"><Siren size={13} /> Draft an incident report</Link>
            </div>
          }
        />
      ) : (
        <div className="grid gap-5 lg:grid-cols-[330px_minmax(0,1fr)]">
          {/* List */}
          <div className="space-y-2">
            {visible.length === 0 && <p className="rounded-xl border border-dashed border-white/10 p-5 text-center text-[12px] text-ink-400">No reports of this kind yet.</p>}
            {visible.map((r) => {
              const m = kindMeta(r.kind);
              const active = selectedId === r.id;
              return (
                <button
                  key={r.id}
                  type="button"
                  onClick={() => setSelectedId(r.id)}
                  className={cls('block w-full rounded-xl border p-3.5 text-left transition', active ? 'border-gold-500/45 bg-gold-500/[0.05] shadow-gold' : 'border-white/[0.07] bg-white/[0.02] hover:border-electric-400/35 hover:bg-electric-500/[0.03]')}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className={cls('chip text-[9.5px]', m.cls)}>{m.icon} {m.label}</span>
                    <span className="font-mono text-[9.5px] text-ink-500">{String(r.createdAt).slice(0, 10)}</span>
                  </div>
                  <div className="mt-1.5 line-clamp-2 text-[12.5px] font-semibold leading-snug text-ink-100">{r.title}</div>
                  {r.summary && <div className="mt-1 line-clamp-2 text-[11px] leading-snug text-ink-400">{r.summary}</div>}
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                    {r.kind === 'incident' && <span className="chip border-warn/30 bg-warn/10 text-[9px] text-[#ffc777]">pending human approval</span>}
                    <span className="font-mono text-[9px] text-ink-500">{r.id}</span>
                  </div>
                </button>
              );
            })}
          </div>

          {/* Detail */}
          <div className="min-w-0">
            {!selectedId ? (
              <EmptyState icon={<FileText size={20} />} title="Select a report" text="Choose a saved report from the list to read it, copy the markdown or download it." />
            ) : detailLoading || !detail ? (
              <Panel className="flex items-center justify-center gap-2 p-12 text-[12.5px] text-ink-400"><Spinner className="text-electric-300" /> Loading report…</Panel>
            ) : (
              <Panel className="overflow-hidden">
                <div className="border-b border-white/[0.07] p-5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={cls('chip text-[10px]', kindMeta(detail.kind).cls)}>{kindMeta(detail.kind).icon} {kindMeta(detail.kind).label}</span>
                        {detail.kind === 'incident' && <span className="chip border-warn/30 bg-warn/10 text-[10px] text-[#ffc777]"><AlertTriangle size={11} /> draft · requires human approval</span>}
                        <span className="font-mono text-[10px] text-ink-500">{detail.id}</span>
                      </div>
                      <h2 className="mt-2 text-balance text-[19px] font-semibold leading-snug tracking-tight text-white">{detail.title}</h2>
                      {detail.summary && <p className="mt-1.5 max-w-2xl text-[12px] leading-relaxed text-ink-400">{detail.summary}</p>}
                      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[10.5px] text-ink-500">
                        <span>Created {new Date(detail.createdAt).toLocaleString()}</span>
                        {detail.createdBy && <span>By {detail.createdBy}</span>}
                        {detail.tags?.length ? <span className="flex flex-wrap gap-1">{detail.tags.map((t) => <span key={t} className="rounded bg-white/[0.04] px-1.5 py-0.5 font-mono text-[9.5px] text-ink-400">{t}</span>)}</span> : null}
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button type="button" className="btn-ghost btn-sm" onClick={() => downloadMd(detail)}><Download size={13} /> Markdown</button>
                      <button type="button" className="btn-ghost btn-sm" onClick={() => downloadJson(detail)}><FileJson size={13} /> JSON</button>
                      <button type="button" className="btn-ghost btn-sm" onClick={async () => { const ok = await copyText(detail.markdown || ''); toast(ok ? 'Markdown copied.' : 'Clipboard unavailable.', ok ? 'success' : 'error'); }}><Copy size={13} /> Copy</button>
                      <button type="button" className="btn-danger btn-sm" onClick={() => remove(detail)}><Trash2 size={13} /> Delete</button>
                    </div>
                  </div>
                </div>
                {detail.kind === 'incident' && (
                  <div className="border-b border-warn/20 bg-warn/[0.05] px-5 py-3 text-[11.5px] leading-relaxed text-ink-300">
                    <strong className="text-[#ffc777]">Decision-support draft.</strong> No containment, notification or recovery action has been executed. A named human must review the evidence and approve each recommendation.
                  </div>
                )}
                <div className="max-h-[70vh] overflow-y-auto bg-navy-950/35 p-5 sm:p-6">
                  <Markdown content={detail.markdown || '_This report has no markdown body._'} />
                </div>
              </Panel>
            )}
          </div>
        </div>
      )}

      <Callout tone="honesty" icon={<Layers size={14} />}>
        Reports are stored as markdown plus structured data in the local workspace (<span className="font-mono text-[11px]">server/.runtime/reports.json</span> by default) so they survive restarts on this machine. They are not encrypted, shared or uploaded anywhere. Use only synthetic or appropriately handled information in this prototype.
      </Callout>
    </div>
  );
}
