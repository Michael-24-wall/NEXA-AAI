import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  Clock3,
  FileText,
  Fingerprint,
  Hash,
  History,
  Info,
  ListTree,
  Lock,
  MessageSquareText,
  Scale,
  Search,
  ShieldAlert,
  Sparkles,
  Upload,
} from 'lucide-react';
import { api, downloadFile, readFileAsBase64 } from '../lib/api';
import { useApp } from '../lib/AppContext';
import type { Finding, ForensicsAnalysis } from '../lib/types';
import { FindingCard } from '../components/FindingCard';
import { Callout, CopyButton, EmptyState, KeyValue, Panel, SectionTitle, SeverityBadge, Spinner, StatCard, StatusPill, TabBar, cls } from '../components/ui';

interface ForensicSample {
  id: string;
  name: string;
  title: string;
  description: string;
  kind: 'text' | 'binary';
  contentText?: string;
  contentBase64?: string;
  bytes: number;
}

function forensicsMarkdown(r: ForensicsAnalysis): string {
  const L: string[] = [];
  L.push(`# Digital Forensics Report — ${r.evidence.name}`);
  L.push('');
  L.push(`**Case ID:** ${r.caseId}  `);
  L.push(`**Custody ID:** ${r.custody.custodyId}  `);
  L.push(`**Generated:** ${r.generatedAt}  `);
  L.push(`**Examiner:** ${r.evidence.examiner}`);
  L.push('');
  L.push('> Original evidence was processed read-only and never modified. Analysis was performed in memory.');
  L.push('');
  L.push('## Evidence metadata');
  L.push(`- **Name:** ${r.evidence.name}`);
  L.push(`- **Detected type:** ${r.evidence.type} (${r.evidence.mime})`);
  L.push(`- **Size:** ${r.evidence.sizeBytes.toLocaleString()} bytes${r.evidence.lineCount !== null ? ` · ${r.evidence.lineCount} lines` : ''}`);
  L.push(`- **SHA-256:** \`${r.evidence.hashes.sha256}\``);
  L.push(`- **SHA-1:** \`${r.evidence.hashes.sha1}\``);
  L.push(`- **MD5:** \`${r.evidence.hashes.md5}\``);
  L.push(`- **Original modified:** ${r.custody.originalModified ? 'YES (unexpected)' : 'No'}`);
  L.push('');
  L.push('## Summary');
  L.push(r.summary.text);
  L.push('');
  L.push('## Timeline');
  if (!r.timeline.length) L.push('No timestamped events were parsed from this evidence.');
  else {
    L.push('| # | Time (UTC) | Category | Severity | Event | Line |');
    L.push('| --- | --- | --- | --- | --- | --- |');
    r.timeline.slice(0, 200).forEach((e: any, i: number) => {
      L.push(`| ${i + 1} | ${e.timestamp} | ${e.category} | ${e.severity} | ${String(e.description || '').replace(/\|/g, '\\|')} | ${e.line} |`);
    });
  }
  L.push('');
  L.push('## Correlation findings');
  if (!r.findings.length) L.push('No correlation findings were raised by the implemented rules. This does not establish that the evidence is benign.');
  else {
    for (const f of r.findings) {
      L.push(`### [${String(f.severity).toUpperCase()}] ${f.title}`);
      L.push(`- **Category:** ${f.category} · **Evidence lines:** ${(f.lineNumbers || [f.line]).join(', ')} · **Confidence:** ${Math.round((f.confidence || 0) * 100)}%`);
      L.push(`- **Detail:** ${f.message}`);
      if (f.remediation) L.push(`- **Recommended validation / action:** ${f.remediation}`);
      L.push('');
    }
  }
  L.push('## Extracted indicators');
  if (!r.indicators.length) L.push('No indicators were extracted.');
  else for (const i of r.indicators) L.push(`- \`${i.value}\` (${i.type}) — ${i.occurrences} occurrence(s)${i.note ? ` · ${i.note}` : ''}`);
  L.push('');
  L.push('## Chain of custody');
  for (const c of r.custody.events) L.push(`- **${c.timestamp}** — ${c.action} by ${c.actor}: ${c.detail}`);
  L.push('');
  L.push(`**Integrity statement:** ${r.custody.integrity}`);
  L.push(`**Handling:** ${r.custody.handling}`);
  L.push('');
  L.push('## Limitations');
  for (const l of r.engine.limitations) L.push(`- ${l}`);
  L.push('');
  L.push('---');
  L.push('*Correlation findings are investigative leads from the supplied evidence, not proof of compromise. Human analyst validation is required.*');
  return L.join('\n');
}

function TimelineView({ events }: { events: any[] }) {
  const [cat, setCat] = useState('all');
  const cats = useMemo(() => {
    const map = new Map<string, number>();
    for (const e of events) map.set(e.category, (map.get(e.category) || 0) + 1);
    return [...map.entries()];
  }, [events]);
  const filtered = events.filter((e) => cat === 'all' || e.category === cat);
  if (!events.length) return <EmptyState icon={<History size={20} />} title="No timestamped events" text="No recognised log timestamps were parsed from this evidence. Metadata, hashes and custody were still recorded." />;
  return (
    <div>
      <div className="mb-4 flex flex-wrap gap-1.5">
        <button type="button" onClick={() => setCat('all')} className={cls('chip transition', cat === 'all' ? 'border-electric-400/50 bg-electric-500/15 text-white' : 'border-white/10 bg-white/[0.02] text-ink-400 hover:text-ink-200')}>All <span className="font-mono text-[10px] opacity-70">{events.length}</span></button>
        {cats.map(([c, n]) => (
          <button key={c} type="button" onClick={() => setCat(c)} className={cls('chip transition', cat === c ? 'border-electric-400/50 bg-electric-500/15 text-white' : 'border-white/10 bg-white/[0.02] text-ink-400 hover:text-ink-200')}>{c.replace(/-/g, ' ')} <span className="font-mono text-[10px] opacity-70">{n}</span></button>
        ))}
      </div>
      <ol className="relative space-y-0 border-l border-white/[0.08] pl-0">
        {filtered.slice(0, 250).map((e) => (
          <li key={e.id} className="relative flex gap-3 pb-4 pl-5 last:pb-0">
            <span className={cls('absolute -left-[5px] top-1.5 h-[9px] w-[9px] rounded-full border-2 border-navy-900', e.severity === 'high' || e.severity === 'critical' ? 'bg-danger' : e.severity === 'medium' ? 'bg-warn' : e.severity === 'low' ? 'bg-electric-400' : 'bg-ink-500')} />
            <div className="min-w-0 flex-1 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3.5 py-2.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-[10.5px] text-electric-300">{String(e.timestamp).replace('T', ' ').replace('.000Z', 'Z')}</span>
                <span className="chip border-white/10 bg-white/[0.03] text-[9.5px] text-ink-300">{e.category}</span>
                <SeverityBadge severity={e.severity} />
                <span className="ml-auto font-mono text-[10px] text-ink-500">line {e.line}</span>
              </div>
              <div className="mt-1.5 text-[12.5px] font-medium leading-snug text-ink-100">{e.description}</div>
              <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-[10.5px] text-ink-400">
                {e.host && <span className="font-mono">host: {e.host}</span>}
                {e.process && <span className="font-mono">process: {e.process}{e.pid ? `[${e.pid}]` : ''}</span>}
                {e.actors?.ip && <span className="font-mono">ip: {e.actors.ip}</span>}
                {e.actors?.user && <span className="font-mono">user: {e.actors.user}</span>}
                {e.actors?.status && <span className="font-mono">http {e.actors.status}</span>}
                {e.timestampNote && <span className="italic text-ink-500">{e.timestampNote}</span>}
              </div>
            </div>
          </li>
        ))}
      </ol>
      {filtered.length > 250 && <p className="mt-3 text-[11px] text-ink-500">Showing the first 250 of {filtered.length} events. The API response contains the full parsed list.</p>}
    </div>
  );
}

export default function DigitalForensics() {
  const { askNexa, bumpData, toast } = useApp();
  const navigate = useNavigate();
  const [samples, setSamples] = useState<ForensicSample[]>([]);
  const [selectedSample, setSelectedSample] = useState<string | null>(null);
  const [upload, setUpload] = useState<{ name: string; contentBase64: string; bytes: number } | null>(null);
  const [caseId, setCaseId] = useState('CASE-DEMO-01');
  const [examiner, setExaminer] = useState('Analyst');
  const [note, setNote] = useState('');
  const [result, setResult] = useState<ForensicsAnalysis | null>(null);
  const [tab, setTab] = useState('timeline');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedReportId, setSavedReportId] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    api.get<{ samples: ForensicSample[] }>('/api/samples/forensics').then((d) => { setSamples(d.samples); }).catch(() => setError('Could not load forensic samples from the backend.'));
  }, []);

  const chooseSample = (s: ForensicSample) => {
    setSelectedSample(s.id);
    setUpload(null);
    setResult(null);
    setSavedReportId(null);
  };

  const onUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    e.target.value = '';
    if (!f) return;
    if (f.size > 5_000_000) {
      toast('Evidence file exceeds the 5 MB prototype limit.', 'error');
      return;
    }
    try {
      const b64 = await readFileAsBase64(f);
      setUpload({ name: f.name, contentBase64: b64, bytes: f.size });
      setSelectedSample(null);
      setResult(null);
      setSavedReportId(null);
      toast(`"${f.name}" loaded into the forensic workspace. Press "Analyse evidence" to hash and examine it.`, 'success');
    } catch {
      toast(`Could not read "${f.name}".`, 'error');
    }
  };

  const run = async () => {
    if (!selectedSample && !upload) {
      toast('Select a sample or upload an evidence file first.', 'error');
      return;
    }
    setLoading(true);
    setError(null);
    setSavedReportId(null);
    try {
      const payload: any = { caseId, examiner, note, referenceYear: new Date().getFullYear() };
      if (selectedSample) payload.sampleId = selectedSample;
      else payload.file = { name: upload!.name, contentBase64: upload!.contentBase64 };
      const res = await api.post<ForensicsAnalysis>('/api/forensics/analyze', payload);
      setResult(res);
      window.setTimeout(() => document.getElementById('forensics-results')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 160);
      setTab(res.timeline.length ? 'timeline' : 'custody');
      bumpData();
      toast(`Evidence analysed read-only: ${res.summary.eventCount} events, ${res.findings.length} correlation finding(s). SHA-256 recorded.`, 'success');
    } catch (e: any) {
      setError(e?.message || 'Forensic analysis failed.');
      toast(e?.message || 'Forensic analysis failed.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const saveReport = async () => {
    if (!result) return;
    try {
      const md = forensicsMarkdown(result);
      const res = await api.post<{ report: any }>('/api/reports', {
        kind: 'forensics',
        title: `Forensics: ${result.evidence.name} (${result.caseId})`,
        summary: `${result.evidence.type} · ${result.summary.eventCount} events · ${result.findings.length} findings · custody ${result.custody.custodyId}`,
        markdown: md,
        createdBy: result.evidence.examiner,
        tags: ['forensics', 'chain-of-custody', result.caseId],
      });
      setSavedReportId(res.report.id);
      bumpData();
      toast(`Forensic report saved as ${res.report.id}.`, 'success');
    } catch (e: any) {
      toast(e?.message || 'Could not save report.', 'error');
    }
  };

  const explain = (f: Finding) => void askNexa(`Explain the "${f.title}" forensic finding in simple terms.`);

  const selectedLabel = selectedSample ? samples.find((s) => s.id === selectedSample)?.name : upload?.name;
  const selectedBytes = selectedSample ? samples.find((s) => s.id === selectedSample)?.bytes : upload?.bytes;

  return (
    <div className="space-y-6">
      <SectionTitle
        eyebrow="Cyber Intelligence Centre · D"
        title="Digital Forensics Workspace"
        subtitle="Hash, type, parse and correlate evidence without changing it. NEXA builds a timeline from logs, extracts indicators, raises temporal correlation leads and records chain of custody with a hash-verified integrity statement."
      />

      <Callout tone="warning" icon={<Lock size={15} />} title="Evidence handling rules">
        Evidence bytes are processed <strong className="text-ink-100">read-only in memory</strong> and never written back or altered. Originals keep their existing hashes; NEXA computes SHA-256, SHA-1 and MD5 from the received bytes and records a custody entry. Use the synthetic samples for demonstration, or authorised evidence you are permitted to examine. Uploaded binary content is not persisted.
      </Callout>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)]">
        {/* Intake */}
        <Panel className="p-4 sm:p-5">
          <div className="mb-3 flex items-center justify-between gap-2">
            <div>
              <div className="label text-gold-400/90">Evidence intake</div>
              <p className="mt-1 text-[12px] text-ink-400">Choose a synthetic evidence sample or upload an authorised file (≤ 5 MB).</p>
            </div>
            <input ref={inputRef} type="file" className="hidden" onChange={onUpload} />
            <button type="button" className="btn-ghost btn-sm" onClick={() => inputRef.current?.click()}><Upload size={13} /> Upload evidence</button>
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            {samples.map((s) => {
              const active = selectedSample === s.id;
              return (
                <button key={s.id} type="button" onClick={() => chooseSample(s)} className={cls('rounded-xl border p-3 text-left transition', active ? 'border-gold-500/50 bg-gold-500/[0.05] shadow-gold' : 'border-white/[0.07] bg-white/[0.02] hover:border-electric-400/40')}>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[12px] font-semibold text-ink-100">{s.title}</span>
                    <span className="chip border-white/10 bg-white/[0.03] text-[9px] text-ink-400">{s.kind}</span>
                  </div>
                  <div className="mt-1 font-mono text-[10px] text-electric-300/80">{s.name} · {s.bytes.toLocaleString()} B</div>
                  <p className="mt-1.5 text-[10.5px] leading-snug text-ink-400">{s.description}</p>
                </button>
              );
            })}
          </div>
          {upload && (
            <div className="mt-3 flex items-center gap-2 rounded-xl border border-electric-400/30 bg-electric-500/[0.06] px-3 py-2.5 text-[11.5px] text-ink-200">
              <FileText size={14} className="text-electric-300" />
              <span className="min-w-0 flex-1 truncate font-mono text-[11px]">{upload.name} · {upload.bytes.toLocaleString()} bytes</span>
              <button type="button" onClick={() => setUpload(null)} className="text-ink-400 hover:text-danger">remove</button>
            </div>
          )}

          <div className="mt-4 grid gap-3 sm:grid-cols-2">
            <label className="block">
              <span className="label mb-1 block">Case ID</span>
              <input className="input font-mono text-[12px]" value={caseId} onChange={(e) => setCaseId(e.target.value)} maxLength={40} placeholder="CASE-2026-001" />
            </label>
            <label className="block">
              <span className="label mb-1 block">Examiner</span>
              <input className="input" value={examiner} onChange={(e) => setExaminer(e.target.value)} maxLength={60} placeholder="Your name / role" />
            </label>
          </div>
          <label className="mt-3 block">
            <span className="label mb-1 block">Handling note (optional)</span>
            <textarea className="input min-h-[64px] resize-y" value={note} onChange={(e) => setNote(e.target.value)} maxLength={300} placeholder="Authorisation reference, context or handling instructions…" />
          </label>
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
            <div className="text-[11px] text-ink-400">{selectedLabel ? <>Selected: <span className="font-mono text-ink-200">{selectedLabel}</span>{selectedBytes !== undefined ? ` · ${selectedBytes.toLocaleString()} bytes` : ''}</> : 'No evidence selected yet'}</div>
            <button type="button" onClick={run} disabled={loading || (!selectedSample && !upload)} className="btn-gold btn-sm">
              {loading ? <Spinner size={13} /> : <Fingerprint size={14} />}
              {loading ? 'Hashing & analysing…' : 'Analyse evidence'}
            </button>
          </div>
          {error && <p className="mt-3 text-[12px] text-danger">{error}</p>}
          <div className="mt-4 border-t border-white/[0.06] pt-3 text-[10.5px] leading-relaxed text-ink-500">
            Outputs: hashes and metadata · event timeline · extracted indicators · correlation findings (leads) · chain-of-custody record. No source file is modified; no external system is contacted.
          </div>
        </Panel>

        {/* Result summary / placeholder */}
        {!result ? (
          <EmptyState icon={<Search size={20} />} title="No evidence analysed yet" text="Select the synthetic SSH auth log to see a timeline with failed logins, a successful key login, privileged commands, account creation and a correlated multi-stage chain — or upload an authorised log file. Hashes and custody are always recorded." />
        ) : (
          <Panel className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="label text-gold-400/90">Evidence summary</div>
                <h3 className="mt-1 flex items-center gap-2 text-[16px] font-semibold text-white"><span className="truncate">{result.evidence.name}</span> <span className="chip border-white/10 bg-white/[0.03] text-[9.5px] text-ink-300">{result.evidence.type}</span></h3>
                <div className="mt-1 font-mono text-[10.5px] text-ink-400 break-anywhere">SHA-256 {result.evidence.hashes.sha256}</div>
              </div>
              <div className="flex shrink-0 flex-wrap gap-2">
                <button type="button" className="btn-ghost btn-sm" onClick={() => askNexa(`Explain the findings from the forensic analysis of ${result.evidence.name}.`)}><MessageSquareText size={13} /> Ask NEXA</button>
                <button type="button" className="btn-ghost btn-sm" onClick={saveReport}>{savedReportId ? <CheckCircle2 size={13} className="text-safe" /> : <FileText size={13} />} {savedReportId ? `Saved ${savedReportId}` : 'Save report'}</button>
                <button type="button" className="btn-ghost btn-sm" onClick={() => { navigate('/incident-response'); toast('Forensic evidence is available as incident evidence in this session.', 'info'); }}><ShieldAlert size={13} /> Incident</button>
              </div>
            </div>
            <p className="mt-3 text-[12px] leading-relaxed text-ink-300">{result.summary.text}</p>
            <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              <StatCard label="Timeline events" value={result.summary.eventCount} icon={<ListTree size={14} />} accent="blue" hint={result.summary.timeframe ? 'parsed & time-ordered' : 'none parsed'} />
              <StatCard label="Correlation findings" value={result.findings.length} icon={<AlertTriangle size={14} />} accent={result.findings.length ? 'gold' : 'green'} hint={`${result.summary.highFindings} high`} />
              <StatCard label="Indicators" value={result.summary.indicatorCount} icon={<Hash size={14} />} accent="slate" hint="unique IPs, URLs, domains" />
              <StatCard label="Custody" value={result.custody.originalModified ? 'ERROR' : 'Intact'} icon={<Lock size={14} />} accent={result.custody.originalModified ? 'red' : 'green'} hint="original not modified" />
            </div>
            {result.summary.unparsedNote && <p className="mt-3 text-[10.5px] italic text-ink-500">{result.summary.unparsedNote}</p>}
          </Panel>
        )}
      </div>

      {result && (
        <div id="forensics-results" className="scroll-mt-24 space-y-4">
          <Panel className="overflow-hidden">
            <div className="border-b border-white/[0.07] px-3 pt-3 sm:px-4">
              <TabBar
                tabs={[
                  { id: 'timeline', label: 'Timeline', icon: <History size={14} />, badge: result.timeline.length },
                  { id: 'findings', label: 'Correlation findings', icon: <AlertTriangle size={14} />, badge: result.findings.length },
                  { id: 'indicators', label: 'Indicators', icon: <Hash size={14} />, badge: result.indicators.length },
                  { id: 'custody', label: 'Chain of custody', icon: <Scale size={14} /> },
                ]}
                active={tab}
                onChange={setTab}
                className="border-0 bg-transparent !p-0 pb-3"
              />
            </div>
            <div className="p-4 sm:p-5">
              {tab === 'timeline' && <TimelineView events={result.timeline} />}
              {tab === 'findings' && (
                <div className="space-y-3">
                  <Callout tone="honesty" icon={<Info size={14} />}>
                    Findings below are <strong className="text-ink-100">temporal correlations</strong> from the supplied evidence. They identify patterns such as failed logins followed by success, privileged execution or account changes. They are investigative leads requiring analyst validation — not a conclusion that a compromise occurred.
                  </Callout>
                  {result.findings.length === 0 ? (
                    <EmptyState icon={<CheckCircle2 size={20} />} title="No correlation findings were raised" text="The implemented rules did not detect a matching temporal pattern. That does not establish that the evidence is benign." />
                  ) : (
                    result.findings.map((f, i) => <FindingCard key={f.id || i} finding={f} defaultOpen={i === 0} onExplain={explain} />)
                  )}
                </div>
              )}
              {tab === 'indicators' && (
                <div>
                  {result.indicators.length === 0 ? (
                    <EmptyState icon={<Hash size={20} />} title="No indicators extracted" text="No IP addresses, URLs, domains, emails or hashes were extracted from the parsed events." />
                  ) : (
                    <div className="overflow-x-auto rounded-xl border border-white/[0.07]">
                      <table className="w-full text-left text-[12px]">
                        <thead className="bg-white/[0.03] text-[10.5px] uppercase tracking-wider text-ink-400">
                          <tr>
                            <th className="px-3 py-2.5">Type</th>
                            <th className="px-3 py-2.5">Indicator</th>
                            <th className="px-3 py-2.5">Occurrences</th>
                            <th className="px-3 py-2.5">First seen</th>
                            <th className="px-3 py-2.5">Lines</th>
                            <th className="px-3 py-2.5">Note</th>
                          </tr>
                        </thead>
                        <tbody>
                          {result.indicators.map((ind: any, i: number) => (
                            <tr key={i} className="border-t border-white/[0.05] align-top">
                              <td className="px-3 py-2"><span className="chip border-white/10 bg-white/[0.03] text-[9.5px] text-ink-300">{ind.type}</span></td>
                              <td className="px-3 py-2 font-mono text-[11px] text-electric-200 break-anywhere">{ind.value}</td>
                              <td className="px-3 py-2 font-mono text-ink-200">{ind.occurrences}</td>
                              <td className="px-3 py-2 font-mono text-[10.5px] text-ink-400">{String(ind.firstSeen).replace('T', ' ').replace('.000Z', 'Z')}</td>
                              <td className="px-3 py-2 font-mono text-[10.5px] text-ink-400">{[...new Set(ind.lines || [])].slice(0, 8).join(', ')}{ind.lines?.length > 8 ? '…' : ''}</td>
                              <td className="px-3 py-2 text-[10.5px] text-ink-400">{ind.note || '—'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}
              {tab === 'custody' && (
                <div className="grid gap-5 lg:grid-cols-[1fr_1fr]">
                  <div>
                    <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><Lock size={14} className="text-safe" /> Chain-of-custody record</div>
                    <div className="grid gap-3 sm:grid-cols-2">
                      <KeyValue label="Custody ID" mono>{result.custody.custodyId}</KeyValue>
                      <KeyValue label="Evidence ID" mono>{result.custody.evidenceId}</KeyValue>
                      <KeyValue label="Case ID" mono>{result.custody.caseId}</KeyValue>
                      <KeyValue label="Examiner">{result.custody.examiner}</KeyValue>
                      <KeyValue label="Received (UTC)">{result.custody.receivedAt}</KeyValue>
                      <KeyValue label="Original modified"><span className={cls('font-semibold', result.custody.originalModified ? 'text-danger' : 'text-safe')}>{result.custody.originalModified ? 'YES' : 'No — read-only'}</span></KeyValue>
                    </div>
                    <div className="mt-4 space-y-2 rounded-xl border border-white/[0.06] bg-navy-950/50 p-3.5 text-[11.5px] leading-relaxed text-ink-300">
                      <p><span className="font-semibold text-ink-100">Handling:</span> {result.custody.handling}</p>
                      <p><span className="font-semibold text-ink-100">Integrity:</span> {result.custody.integrity}</p>
                    </div>
                    <div className="mt-4">
                      <div className="label mb-2">Custody events</div>
                      <ol className="space-y-2">
                        {result.custody.events.map((c, i) => (
                          <li key={i} className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2">
                            <div className="flex flex-wrap items-center gap-2 text-[10.5px]">
                              <StatusPill status="completed" label={c.action} />
                              <span className="font-mono text-ink-400">{c.timestamp}</span>
                              <span className="text-ink-400">by {c.actor}</span>
                            </div>
                            <p className="mt-1 text-[11.5px] leading-snug text-ink-300">{c.detail}</p>
                          </li>
                        ))}
                      </ol>
                    </div>
                  </div>
                  <div>
                    <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><Hash size={14} className="text-gold-300" /> Hash values</div>
                    <div className="space-y-2.5">
                      {[
                        { label: 'SHA-256', value: result.evidence.hashes.sha256 },
                        { label: 'SHA-1', value: result.evidence.hashes.sha1 },
                        { label: 'MD5', value: result.evidence.hashes.md5 },
                      ].map((h) => (
                        <div key={h.label} className="rounded-xl border border-white/[0.07] bg-navy-950/60 px-3 py-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="label">{h.label}</span>
                            <CopyButton text={h.value} label="Copy" className="!px-2 !py-1" />
                          </div>
                          <div className="mt-1 break-anywhere font-mono text-[11px] leading-relaxed text-electric-200">{h.value}</div>
                        </div>
                      ))}
                    </div>
                    <Callout tone="honesty" className="mt-3">
                      SHA-256 is the primary integrity value. MD5 and SHA-1 are included for legacy interoperability only and should not be relied on alone. Re-hash the original evidence independently and compare SHA-256 values to verify correspondence.
                    </Callout>
                    <div className="mt-3 rounded-xl border border-white/[0.06] bg-white/[0.02] p-3.5 text-[11px] leading-relaxed text-ink-400">
                      <div className="mb-1 font-semibold text-ink-200">Export this analysis</div>
                      <div className="flex flex-wrap gap-2">
                        <button type="button" className="btn-subtle btn-sm" onClick={() => downloadFile(`forensics-${result.evidence.name}.md`, forensicsMarkdown(result))}><FileText size={13} /> Download markdown</button>
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </Panel>

          <Callout tone="honesty" icon={<Info size={14} />}>
            <strong className="text-ink-100">Limits of this analysis:</strong> {result.engine.limitations.join(' ')}
          </Callout>
        </div>
      )}
    </div>
  );
}
